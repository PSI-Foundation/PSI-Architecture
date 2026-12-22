#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Stage 1 ssh-keygen -Y DSSE V3 wrapper with monotonic_epoch anti-replay guard.

The envelope wire format is the Tier 1A V3 contract: a canonical JSON body
bound with ``monotonic_epoch``, ``alg``, and ``cipher_suite`` is signed over a
standard DSSE Pre-Authentication Encoding (PAE, prefix ``DSSEv1`` per the DSSE
spec), together with a real ``ssh-keygen -Y sign`` Ed25519 signature and a
caller-supplied post-quantum signature entry (``pq_signer`` / ``pq_verifier``).
This scaffold deliberately does not bundle an ML-DSA/SLH-DSA signer; production
callers must inject the real primitive.  No non-secret hash is ever accepted as
a PQ signature.

``MonotonicEpochTracker`` persists the highest accepted epoch per stream in an
owner-private 0700/0600 store and uses an exclusive ``flock`` so concurrent
verifiers cannot both accept a replayed or downgraded epoch.
"""
from __future__ import annotations

import base64
import fcntl
import json
import os
import shutil
import stat
import subprocess
import tempfile
from collections.abc import Callable
from pathlib import Path
from typing import Any

DSSE_V3_SCHEMA_VERSION = "gts.psi.dsse_envelope/v3.0"
DSSE_V3_NAMESPACE = "gts.hikari.dsse.v3"

ALLOWED_ENVELOPE_ALGS = frozenset({
    "ssh-ed25519+ml-dsa-65",
    "ssh-ed25519+slh-dsa-128s",
    "ssh-ed25519+ml-dsa-87",
})

ALLOWED_CIPHER_SUITES = frozenset({
    "hybrid-mlkem768-x25519-mldsa65-sha256",
    "hybrid-mlkem768-x25519-slhdsa128s-sha256",
    "hybrid-mlkem1024-x448-mldsa87-sha512",
})

ALLOWED_SIG_ALGS = frozenset({
    "ssh-ed25519",
    "ml-dsa-65",
    "ml-dsa-87",
    "slh-dsa-128s",
    "slh-dsa-256s",
})


class DsseVerificationError(ValueError):
    """Raised when a V3 DSSE envelope fails schema, signature, or epoch checks."""


def canonical_pae(payload_type: str, payload_bytes: bytes) -> bytes:
    """DSSE Pre-Authentication Encoding (PAE) per the DSSE specification.

    The PAE prefix is fixed by the spec as ``DSSEv1`` regardless of the
    envelope's own schema version, so standard DSSE verifiers can interop.
    """
    ptype = payload_type.encode("utf-8")
    return (
        f"DSSEv1 {len(ptype)} ".encode("ascii")
        + ptype
        + f" {len(payload_bytes)} ".encode("ascii")
        + payload_bytes
    )


def _strict_epoch(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise DsseVerificationError("monotonic_epoch must be an integer >= 1")
    return value


def _require_callable(name: str, value: object) -> Callable:
    if not callable(value):
        raise DsseVerificationError(f"{name} must be callable")
    return value


def _require_nonempty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value:
        raise DsseVerificationError(f"{name} must be a non-empty string")
    return value


class MonotonicEpochTracker:
    """Owner-private 0700/0600 tracker preventing monotonic_epoch replay or downgrade.

    A sibling ``<state>.lock`` file is held with an exclusive ``flock`` for the
    read-check-write critical section, so two concurrent verifiers cannot both
    accept the same epoch.
    """

    def __init__(self, state_path: Path) -> None:
        self._state_path = Path(state_path)
        self._dir = self._state_path.parent
        self._lock_path = self._state_path.with_name(self._state_path.name + ".lock")

    def _ensure_private_dir(self) -> None:
        try:
            self._dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        except FileExistsError as exc:
            raise DsseVerificationError("epoch state path is not an owner-private directory") from exc
        d_stat = self._dir.lstat()
        if not stat.S_ISDIR(d_stat.st_mode) or stat.S_ISLNK(d_stat.st_mode) or d_stat.st_uid != os.geteuid():
            raise DsseVerificationError("epoch state directory is not owner-private")
        os.chmod(self._dir, 0o700)

    def _read_state(self) -> dict[str, int]:
        if self._state_path.is_symlink():
            raise DsseVerificationError("epoch state path must not be a symlink")
        if not self._state_path.exists():
            return {}
        flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(self._state_path, flags)
        try:
            f_stat = os.fstat(fd)
            if not stat.S_ISREG(f_stat.st_mode) or f_stat.st_uid != os.geteuid():
                raise DsseVerificationError("epoch state file is not owner-private")
            if f_stat.st_mode & 0o077:
                raise DsseVerificationError("epoch state file must be owner-only (0600)")
            raw = os.read(fd, 65536).decode("utf-8")
        finally:
            os.close(fd)
        if not raw.strip():
            return {}
        data = json.loads(raw)
        if not isinstance(data, dict):
            raise DsseVerificationError("corrupt epoch state store")
        return {str(k): _strict_epoch(v) for k, v in data.items()}

    def _write_state(self, epochs: dict[str, int]) -> None:
        encoded = json.dumps(epochs, sort_keys=True, indent=2).encode("utf-8")
        tmp_path = self._dir / f".epochs.{os.getpid()}.tmp"
        flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
        fd = os.open(tmp_path, flags, 0o600)
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, encoded)
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp_path, self._state_path)
        os.chmod(self._state_path, 0o600)

    def check_and_advance(self, stream_key: str, epoch: int) -> int:
        epoch = _strict_epoch(epoch)
        stream_key = _require_nonempty_str("stream_key", stream_key)
        self._ensure_private_dir()
        if self._lock_path.is_symlink():
            raise DsseVerificationError("epoch lock path must not be a symlink")
        lock_fd = os.open(self._lock_path, os.O_RDWR | os.O_CREAT, 0o600)
        try:
            os.fchmod(lock_fd, 0o600)
            fcntl.flock(lock_fd, fcntl.LOCK_EX)
            epochs = self._read_state()
            last_epoch = epochs.get(stream_key, 0)
            if epoch <= last_epoch:
                raise DsseVerificationError(
                    f"non-monotonic epoch {epoch} rejected (last accepted: {last_epoch})"
                )
            epochs[stream_key] = epoch
            self._write_state(epochs)
            return epoch
        finally:
            try:
                fcntl.flock(lock_fd, fcntl.LOCK_UN)
            finally:
                os.close(lock_fd)


def _ssh_keygen_sign(
    ssh_keygen_bin: str,
    private_key_path: Path,
    pae_bytes: bytes,
    namespace: str,
) -> str:
    with tempfile.TemporaryDirectory(prefix="hikari-dsse-sign-") as tmp:
        tmp_dir = Path(tmp)
        os.chmod(tmp_dir, 0o700)
        data_file = tmp_dir / "pae.bin"
        data_file.write_bytes(pae_bytes)
        cmd = [
            ssh_keygen_bin,
            "-Y",
            "sign",
            "-f",
            str(private_key_path),
            "-n",
            namespace,
            str(data_file),
        ]
        res = subprocess.run(cmd, shell=False, text=True, capture_output=True, check=False)
        if res.returncode != 0:
            raise DsseVerificationError(f"ssh-keygen -Y sign failed: {res.stderr.strip()}")
        sig_file = Path(f"{data_file}.sig")
        if not sig_file.is_file():
            raise DsseVerificationError("ssh-keygen -Y sign produced no .sig file")
        return sig_file.read_text(encoding="utf-8")


def _ssh_keygen_verify(
    ssh_keygen_bin: str,
    allowed_signers_line: str,
    signer_identity: str,
    pae_bytes: bytes,
    sig_armor: str,
    namespace: str,
) -> bool:
    with tempfile.TemporaryDirectory(prefix="hikari-dsse-verify-") as tmp:
        tmp_dir = Path(tmp)
        os.chmod(tmp_dir, 0o700)
        allowed_file = tmp_dir / "allowed_signers"
        sig_file = tmp_dir / "pae.bin.sig"
        allowed_file.write_text(allowed_signers_line.strip() + "\n", encoding="utf-8")
        sig_file.write_text(sig_armor, encoding="utf-8")
        cmd = [
            ssh_keygen_bin,
            "-Y",
            "verify",
            "-f",
            str(allowed_file),
            "-I",
            signer_identity,
            "-n",
            namespace,
            "-s",
            str(sig_file),
        ]
        res = subprocess.run(
            cmd,
            input=pae_bytes,
            shell=False,
            capture_output=True,
            check=False,
        )
        return res.returncode == 0


def sign_dsse_v3(
    *,
    payload_type: str,
    body: dict[str, Any],
    monotonic_epoch: int,
    alg: str,
    cipher_suite: str,
    ssh_key_id: str,
    ssh_private_key_path: Path,
    pq_key_id: str,
    pq_alg: str,
    pq_signer: Callable[[str, str, str, bytes], str],
    ssh_keygen_path: str | None = None,
    namespace: str = DSSE_V3_NAMESPACE,
) -> dict[str, object]:
    """Create a V3 DSSE envelope with a real SSH signature and caller-supplied PQ signature.

    ``body`` is wrapped in a canonical signed envelope containing
    ``monotonic_epoch``, ``alg``, ``cipher_suite``, and ``body`` before signing,
    so the epoch and algorithm metadata are cryptographically bound and cannot
    be replayed by editing the outer envelope fields.

    ``pq_signer`` is required: this scaffold does not bundle ML-DSA/SLH-DSA
    primitives, and a non-secret digest must never be substituted for a
    signature.  The callable receives ``(key_id, alg, cipher_suite, pae)`` and
    returns the PQ signature scalar.
    """
    epoch = _strict_epoch(monotonic_epoch)
    if not isinstance(alg, str) or alg not in ALLOWED_ENVELOPE_ALGS:
        raise DsseVerificationError(f"unsupported envelope alg: {alg!r}")
    if not isinstance(cipher_suite, str) or cipher_suite not in ALLOWED_CIPHER_SUITES:
        raise DsseVerificationError(f"unsupported cipher_suite: {cipher_suite!r}")
    if not isinstance(pq_alg, str) or pq_alg not in ALLOWED_SIG_ALGS or pq_alg == "ssh-ed25519":
        raise DsseVerificationError(f"unsupported pq hybrid alg: {pq_alg!r}")
    _require_nonempty_str("ssh_key_id", ssh_key_id)
    _require_nonempty_str("pq_key_id", pq_key_id)
    _require_nonempty_str("payload_type", payload_type)
    if len(payload_type) > 128:
        raise DsseVerificationError("payload_type exceeds the V3 schema maxLength of 128")
    if not isinstance(body, dict):
        raise DsseVerificationError("body must be a JSON object")
    pq_signer = _require_callable("pq_signer", pq_signer)
    if not Path(ssh_private_key_path).is_file():
        raise DsseVerificationError("ssh_private_key_path must be a file")

    keygen_bin = ssh_keygen_path or shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"
    bound_payload = {
        "monotonic_epoch": epoch,
        "alg": alg,
        "cipher_suite": cipher_suite,
        "body": body,
    }
    canonical_payload = json.dumps(
        bound_payload, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    pae = canonical_pae(payload_type, canonical_payload)
    ssh_sig = _ssh_keygen_sign(keygen_bin, Path(ssh_private_key_path), pae, namespace)
    pq_sig = pq_signer(pq_key_id, pq_alg, cipher_suite, pae)
    if not isinstance(pq_sig, str) or not pq_sig:
        raise DsseVerificationError("pq_signer must return a non-empty string signature")

    return {
        "schema_version": DSSE_V3_SCHEMA_VERSION,
        "monotonic_epoch": epoch,
        "alg": alg,
        "cipher_suite": cipher_suite,
        "payload_type": payload_type,
        "payload_b64": base64.b64encode(canonical_payload).decode("ascii"),
        "signatures": [
            {
                "key_id": ssh_key_id,
                "alg": "ssh-ed25519",
                "cipher_suite": cipher_suite,
                "sig_role": "classical_ssh",
                "sig": ssh_sig,
            },
            {
                "key_id": pq_key_id,
                "alg": pq_alg,
                "cipher_suite": cipher_suite,
                "sig_role": "pq_hybrid",
                "sig": pq_sig,
            },
        ],
    }


def verify_dsse_v3(
    envelope: dict[str, object],
    *,
    stream_key: str,
    epoch_tracker: MonotonicEpochTracker,
    allowed_signers_line: str,
    signer_identity: str,
    pq_verifier: Callable[[str, str, str, bytes, str], bool],
    ssh_keygen_path: str | None = None,
    namespace: str = DSSE_V3_NAMESPACE,
) -> dict[str, Any]:
    """Verify V3 structure, SSH signature, caller-supplied PQ signature, and epoch.

    ``pq_verifier`` is required for the same reason as ``pq_signer``: the
    verifier must not fall back to a publicly computable digest.  Returns the
    signed ``body`` object after verifying that the epoch and algorithm
    metadata are bound inside the signed payload.
    """
    pq_verifier = _require_callable("pq_verifier", pq_verifier)
    required_keys = {
        "schema_version",
        "monotonic_epoch",
        "alg",
        "cipher_suite",
        "payload_type",
        "payload_b64",
        "signatures",
    }
    if not isinstance(envelope, dict) or set(envelope.keys()) != required_keys:
        raise DsseVerificationError("envelope keys must match V3 schema without extra fields")
    if envelope["schema_version"] != DSSE_V3_SCHEMA_VERSION:
        raise DsseVerificationError("invalid DSSE V3 schema_version")
    alg = envelope["alg"]
    cipher_suite = envelope["cipher_suite"]
    if not isinstance(alg, str) or alg not in ALLOWED_ENVELOPE_ALGS:
        raise DsseVerificationError("invalid envelope alg")
    if not isinstance(cipher_suite, str) or cipher_suite not in ALLOWED_CIPHER_SUITES:
        raise DsseVerificationError("invalid envelope cipher_suite")

    epoch = _strict_epoch(envelope["monotonic_epoch"])
    payload_type = envelope["payload_type"]
    payload_b64 = envelope["payload_b64"]
    sigs = envelope["signatures"]
    if not isinstance(payload_type, str) or not payload_type:
        raise DsseVerificationError("invalid payload_type")
    if len(payload_type) > 128:
        raise DsseVerificationError("payload_type exceeds the V3 schema maxLength of 128")
    if not isinstance(payload_b64, str) or not payload_b64:
        raise DsseVerificationError("invalid payload_b64")
    if not isinstance(sigs, list) or len(sigs) < 2:
        raise DsseVerificationError("hybrid V3 envelope requires at least 2 signatures")

    try:
        payload_bytes = base64.b64decode(payload_b64, validate=True)
        decoded_payload = json.loads(payload_bytes.decode("utf-8"))
    except Exception as exc:
        raise DsseVerificationError("invalid base64/JSON payload") from exc
    if not isinstance(decoded_payload, dict):
        raise DsseVerificationError("signed payload must be a JSON object")
    if decoded_payload.get("monotonic_epoch") != epoch:
        raise DsseVerificationError("signed payload monotonic_epoch does not match envelope")
    if decoded_payload.get("alg") != alg:
        raise DsseVerificationError("signed payload alg does not match envelope")
    if decoded_payload.get("cipher_suite") != cipher_suite:
        raise DsseVerificationError("signed payload cipher_suite does not match envelope")
    if "body" not in decoded_payload:
        raise DsseVerificationError("signed payload missing bound body")

    pae = canonical_pae(payload_type, payload_bytes)
    keygen_bin = ssh_keygen_path or shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"

    sig_entry_keys = {"key_id", "alg", "cipher_suite", "sig_role", "sig"}
    seen_roles: set[str] = set()
    for entry in sigs:
        if not isinstance(entry, dict) or set(entry.keys()) != sig_entry_keys:
            raise DsseVerificationError("invalid signature entry keys")
        key_id = entry["key_id"]
        s_alg = entry["alg"]
        s_suite = entry["cipher_suite"]
        role = entry["sig_role"]
        sig_val = entry["sig"]
        if not isinstance(key_id, str) or not key_id:
            raise DsseVerificationError("invalid key_id")
        if not isinstance(s_alg, str) or s_alg not in ALLOWED_SIG_ALGS:
            raise DsseVerificationError("invalid signature alg")
        if s_suite != cipher_suite:
            raise DsseVerificationError("signature cipher_suite mismatch")
        if role not in ("classical_ssh", "pq_hybrid") or not isinstance(sig_val, str) or not sig_val:
            raise DsseVerificationError("invalid signature role or value")
        seen_roles.add(role)

        if role == "classical_ssh":
            if s_alg != "ssh-ed25519" or not _ssh_keygen_verify(
                keygen_bin,
                allowed_signers_line,
                signer_identity,
                pae,
                sig_val,
                namespace,
            ):
                raise DsseVerificationError("ssh-keygen -Y verification failed")
        else:
            if s_alg == "ssh-ed25519":
                raise DsseVerificationError("pq_hybrid entry cannot use ssh-ed25519")
            if not pq_verifier(key_id, s_alg, s_suite, pae, sig_val):
                raise DsseVerificationError("hybrid PQC signature verification failed")

    if seen_roles != {"classical_ssh", "pq_hybrid"}:
        raise DsseVerificationError("both classical_ssh and pq_hybrid signatures are required")

    epoch_tracker.check_and_advance(stream_key, epoch)
    return decoded_payload["body"]