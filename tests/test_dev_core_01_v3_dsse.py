# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Tests for Tier 1A V3 DSSE schemas, ssh-keygen -Y signatures, and monotonic_epoch replay guards.

The post-quantum component is exercised with an explicit test-only signer and
verifier pair; the tool requires both and never defaults to a publicly
computable digest.  The classical SSH signature is always real
(``ssh-keygen -Y``).
"""
from __future__ import annotations

import base64
import copy
import hashlib
import hmac
import json
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from collections.abc import Callable
from pathlib import Path
from typing import cast

PACKAGE_ROOT = Path(__file__).resolve().parents[1]
if str(PACKAGE_ROOT) not in sys.path:
    sys.path.insert(0, str(PACKAGE_ROOT))

from jsonschema import Draft202012Validator, ValidationError

from tools.dsse_monotonic_epoch import (
    DSSE_V3_SCHEMA_VERSION,
    DsseVerificationError,
    MonotonicEpochTracker,
    canonical_pae,
    sign_dsse_v3,
    verify_dsse_v3,
)

REPO_ROOT = PACKAGE_ROOT
SCHEMAS_DIR = REPO_ROOT / "schemas"
PACKAGED_SCHEMAS_DIR = REPO_ROOT / "gts_psi" / "schemas"
SSH_KEYGEN = shutil.which("ssh-keygen") or "/usr/bin/ssh-keygen"


def _test_only_pq_signer(key_id: str, alg: str, cipher_suite: str, pae: bytes) -> str:
    """Test double only: non-cryptographic, never a production default."""
    digest = hashlib.sha256(
        b"gts-test-only-pq-v3\x00"
        + key_id.encode("utf-8")
        + b"\x00"
        + alg.encode("utf-8")
        + b"\x00"
        + cipher_suite.encode("utf-8")
        + b"\x00"
        + pae
    ).hexdigest()
    return f"pqhybrid:test:{alg}:{digest}"


def _test_only_pq_verifier(
    key_id: str, alg: str, cipher_suite: str, pae: bytes, sig: str
) -> bool:
    expected = _test_only_pq_signer(key_id, alg, cipher_suite, pae)
    return hmac.compare_digest(sig, expected)


class DevCore01V3DsseTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory(prefix="gts_v3_dsse_test_")
        self.addCleanup(self._tmp.cleanup)
        self.tmp_path = Path(self._tmp.name)
        self.key_path = self.tmp_path / "id_ed25519_test"
        subprocess.run(
            [
                SSH_KEYGEN,
                "-t",
                "ed25519",
                "-N",
                "",
                "-f",
                str(self.key_path),
                "-C",
                "dev-core-01-test",
            ],
            shell=False,
            check=True,
            capture_output=True,
            text=True,
        )
        pub_line = self.key_path.with_suffix(".pub").read_text(encoding="utf-8").strip()
        self.identity = "operator@hikari.local"
        self.allowed_line = f"{self.identity} {pub_line}"
        self.tracker = MonotonicEpochTracker(self.tmp_path / "state" / "epochs.json")

        self.dsse_schema = json.loads(
            (SCHEMAS_DIR / "dsse_envelope.v3.schema.json").read_text(encoding="utf-8")
        )
        self.cap_schema = json.loads(
            (SCHEMAS_DIR / "capability_envelope.v3.schema.json").read_text(encoding="utf-8")
        )
        Draft202012Validator.check_schema(self.dsse_schema)
        Draft202012Validator.check_schema(self.cap_schema)
        self.dsse_validator = Draft202012Validator(self.dsse_schema)
        self.cap_validator = Draft202012Validator(self.cap_schema)

    def _sign(
        self,
        body: dict,
        epoch: int,
        alg: str,
        cipher_suite: str,
        pq_alg: str,
        *,
        ssh_key_id: str = "ssh-test-1",
        pq_key_id: str = "pq-test-1",
    ) -> dict:
        return sign_dsse_v3(
            payload_type="application/vnd.gts.capability+json",
            body=body,
            monotonic_epoch=epoch,
            alg=alg,
            cipher_suite=cipher_suite,
            ssh_key_id=ssh_key_id,
            ssh_private_key_path=self.key_path,
            pq_key_id=pq_key_id,
            pq_alg=pq_alg,
            pq_signer=_test_only_pq_signer,
        )

    def _verify(self, envelope: dict, stream_key: str, tracker=None) -> dict:
        return verify_dsse_v3(
            envelope,
            stream_key=stream_key,
            epoch_tracker=self.tracker if tracker is None else tracker,
            allowed_signers_line=self.allowed_line,
            signer_identity=self.identity,
            pq_verifier=_test_only_pq_verifier,
        )

    def _assert_verify_rejects(self, envelope: dict, stream_key: str, tracker=None) -> None:
        with self.assertRaises(DsseVerificationError):
            self._verify(envelope, stream_key, tracker=tracker)

    def _capability(self, dsse_envelope: dict) -> dict:
        return {
            "schema_version": "psi.capability_envelope/v3.0",
            "envelope_id": "env-dev-core-01-test",
            "monotonic_epoch": dsse_envelope["monotonic_epoch"],
            "issued_at_utc": "2026-12-12T21:00:00Z",
            "expires_at_utc": "2026-12-12T21:30:00Z",
            "plan_digest_sha256": "a" * 64,
            "pre_state_git_sha": "c2acb68",
            "invariants_sha256": "b" * 64,
            "allowed_write_roots": ["/var/lib/gts-ai/worktrees/lane2-dev-core-xrd-01"],
            "network_egress": "DENY_ALL",
            "dsse_envelope": dsse_envelope,
        }

    def test_v3_schemas_are_valid_draft_2020_12_and_closed(self) -> None:
        packaged_dsse = json.loads(
            (PACKAGED_SCHEMAS_DIR / "dsse_envelope.v3.schema.json").read_text(encoding="utf-8")
        )
        packaged_cap = json.loads(
            (PACKAGED_SCHEMAS_DIR / "capability_envelope.v3.schema.json").read_text(encoding="utf-8")
        )
        self.assertEqual(self.dsse_schema, packaged_dsse)
        self.assertEqual(self.cap_schema, packaged_cap)
        for name, schema in (
            ("dsse", self.dsse_schema),
            ("capability", self.cap_schema),
        ):
            with self.subTest(schema=name):
                self.assertEqual(
                    schema["$schema"], "https://json-schema.org/draft/2020-12/schema"
                )
                self.assertIs(schema["additionalProperties"], False)

        sigs = self.dsse_schema["properties"]["signatures"]
        self.assertEqual(sigs["minItems"], 2)
        self.assertEqual(sigs["maxItems"], 4)
        self.assertIs(sigs["items"]["additionalProperties"], False)
        self.assertEqual(
            set(sigs["items"]["required"]),
            {"key_id", "alg", "cipher_suite", "sig_role", "sig"},
        )
        self.assertEqual(len(sigs["allOf"]), 2)
        embedded = self.cap_schema["properties"]["dsse_envelope"]
        self.assertEqual(
            embedded["properties"]["schema_version"]["const"], DSSE_V3_SCHEMA_VERSION
        )
        self.assertEqual(embedded["properties"]["signatures"]["minItems"], 2)
        self.assertEqual(embedded["properties"]["signatures"]["allOf"], sigs["allOf"])

        # The legacy scheme-keyed wire format must be rejected.
        legacy = {
            "schema_version": "psi.dsse_envelope/v3.0",
            "monotonic_epoch": 1,
            "alg": "hybrid-ssh-ed25519+ML-DSA-65",
            "cipher_suite": "x",
            "payload_type": "t",
            "payload_b64": "eA==",
            "signatures": [
                {"key_id": "k", "scheme": "ML-DSA", "sig": "AA"},
                {"key_id": "k2", "scheme": "ssh-ed25519", "sig": "AA"},
            ],
        }
        with self.assertRaises(ValidationError):
            self.dsse_validator.validate(legacy)

    def test_hybrid_sign_verify_replay_and_downgrade(self) -> None:
        body1 = {"capability": "read_repo", "epoch": 1}
        env1 = self._sign(
            body1,
            1,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        self.assertEqual(self._verify(env1, "stream-alpha"), body1)
        self._assert_verify_rejects(env1, "stream-alpha")  # replay

        body2 = {"capability": "read_repo", "epoch": 2}
        env2 = self._sign(
            body2,
            2,
            "ssh-ed25519+slh-dsa-128s",
            "hybrid-mlkem768-x25519-slhdsa128s-sha256",
            "slh-dsa-128s",
        )
        self.assertEqual(self._verify(env2, "stream-alpha"), body2)

        body_down = {"capability": "read_repo", "epoch": 1}
        env_down = self._sign(
            body_down,
            1,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        self._assert_verify_rejects(env_down, "stream-alpha")  # downgrade after epoch 2

    def test_rejects_extra_properties_and_tampered_signatures_but_allows_reordering(self) -> None:
        env = self._sign(
            {"ok": True},
            1,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )

        extra = copy.deepcopy(env)
        extra["unexpected_extra_field"] = "forbidden"
        self._assert_verify_rejects(extra, "stream-extra")

        tampered_pq = copy.deepcopy(env)
        tampered_pq["signatures"][1]["sig"] = "pqhybrid:tampered"
        self._assert_verify_rejects(tampered_pq, "stream-tamper-pq")

        tampered_ssh = copy.deepcopy(env)
        # Cross-wire the two signature scalars so neither the SSH nor the PQ check can pass.
        (
            tampered_ssh["signatures"][0]["sig"],
            tampered_ssh["signatures"][1]["sig"],
        ) = (
            tampered_ssh["signatures"][1]["sig"],
            tampered_ssh["signatures"][0]["sig"],
        )
        self._assert_verify_rejects(tampered_ssh, "stream-tamper-ssh")

        only_classical = copy.deepcopy(env)
        only_classical["signatures"] = [only_classical["signatures"][0]]
        self._assert_verify_rejects(only_classical, "stream-missing-pq")
        with self.assertRaises(ValidationError):
            self.dsse_validator.validate(only_classical)

        swapped = copy.deepcopy(env)
        swapped["signatures"] = list(reversed(swapped["signatures"]))
        self.assertEqual(self._verify(swapped, "stream-order"), {"ok": True})

    def test_live_ssh_signature_and_epoch_binding_reject_tampering(self) -> None:
        body = {"action": "stage", "slice": "DEV-CORE-01"}
        env = self._sign(
            body,
            2,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        self.assertEqual(self._verify(env, "stream-live"), body)

        raw = json.loads(base64.b64decode(env["payload_b64"]).decode("utf-8"))
        raw["body"]["action"] = "mutated"
        payload_tampered = copy.deepcopy(env)
        payload_tampered["payload_b64"] = base64.b64encode(
            json.dumps(raw, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).decode("ascii")
        self._assert_verify_rejects(payload_tampered, "stream-tamper")

        epoch_tampered = copy.deepcopy(env)
        epoch_tampered["monotonic_epoch"] = 99
        self._assert_verify_rejects(epoch_tampered, "stream-tamper")

        alg_tampered = copy.deepcopy(env)
        alg_tampered["alg"] = "ssh-ed25519+ml-dsa-87"
        self._assert_verify_rejects(alg_tampered, "stream-tamper")

        # Failed attempts must not advance the stream; the original still verifies.
        self.assertEqual(self._verify(env, "stream-tamper"), body)
        self._assert_verify_rejects(env, "stream-tamper")  # now a replay

    def test_capability_envelope_schema_accepts_v3_dsse_and_rejects_negatives(self) -> None:
        env = self._sign(
            {"capability": "read_repo"},
            4,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        cap = self._capability(env)
        self.assertEqual(list(self.cap_validator.iter_errors(cap)), [])

        bad_extra = copy.deepcopy(cap)
        bad_extra["unexpected"] = True
        self.assertTrue(list(self.cap_validator.iter_errors(bad_extra)))

        bad_one_sig = copy.deepcopy(cap)
        bad_one_sig["dsse_envelope"]["signatures"] = [
            bad_one_sig["dsse_envelope"]["signatures"][0]
        ]
        self.assertTrue(list(self.cap_validator.iter_errors(bad_one_sig)))

        bad_role = copy.deepcopy(cap)
        bad_role["dsse_envelope"]["signatures"][1]["sig_role"] = "classical_ssh"
        self.assertTrue(list(self.cap_validator.iter_errors(bad_role)))

        bad_alg = copy.deepcopy(cap)
        bad_alg["dsse_envelope"]["alg"] = "rsa-sha1"
        self.assertTrue(list(self.cap_validator.iter_errors(bad_alg)))

        missing_cs = copy.deepcopy(cap)
        del missing_cs["dsse_envelope"]["signatures"][0]["cipher_suite"]
        self.assertTrue(list(self.cap_validator.iter_errors(missing_cs)))

    def test_tracker_persists_state_and_rejects_concurrent_or_tampered_storage(self) -> None:
        state = self.tmp_path / "state" / "epochs.json"
        t1 = MonotonicEpochTracker(state)
        env1 = self._sign(
            {"p": 1},
            1,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        self.assertEqual(self._verify(env1, "stream-persist", tracker=t1), {"p": 1})

        t2 = MonotonicEpochTracker(state)
        self._assert_verify_rejects(env1, "stream-persist", tracker=t2)

        env2 = self._sign(
            {"p": 2},
            2,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        self.assertEqual(self._verify(env2, "stream-persist", tracker=t2), {"p": 2})

        # Concurrent verification of the same epoch: exactly one winner.
        t3 = MonotonicEpochTracker(state)
        env3 = self._sign(
            {"p": 3},
            3,
            "ssh-ed25519+ml-dsa-65",
            "hybrid-mlkem768-x25519-mldsa65-sha256",
            "ml-dsa-65",
        )
        results: list[dict] = []
        errors: list[Exception] = []
        barrier = threading.Barrier(2)

        def worker() -> None:
            barrier.wait()
            try:
                results.append(self._verify(env3, "stream-concurrent", tracker=t3))
            except DsseVerificationError as exc:
                errors.append(exc)

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        self.assertEqual(len(results), 1)
        self.assertEqual(len(errors), 1)
        self.assertEqual(results[0], {"p": 3})
        self._assert_verify_rejects(env3, "stream-concurrent", tracker=t3)

        for bad_epoch in (0, True, -1):
            with self.assertRaises(DsseVerificationError):
                t3.check_and_advance("stream-types", bad_epoch)

        # Loose state-file permissions are rejected rather than trusted.
        state.chmod(0o644)
        with self.assertRaises(DsseVerificationError):
            t3.check_and_advance("stream-modes", 4)

        # A symlinked state directory is rejected.
        external = self.tmp_path / "external"
        external.mkdir()
        link = self.tmp_path / "linked-state"
        link.symlink_to(external, target_is_directory=True)
        t4 = MonotonicEpochTracker(link / "epochs.json")
        with self.assertRaises(DsseVerificationError):
            t4.check_and_advance("stream-symlink", 1)

        # A symlinked lock file is rejected.
        good_state = self.tmp_path / "state2" / "epochs.json"
        good_state.parent.mkdir()
        good_state.write_text("{}", encoding="utf-8")
        good_state.chmod(0o600)
        lock = good_state.with_name(good_state.name + ".lock")
        external_file = self.tmp_path / "lock-target"
        external_file.write_text("x", encoding="utf-8")
        lock.symlink_to(external_file)
        t5 = MonotonicEpochTracker(good_state)
        with self.assertRaises(DsseVerificationError):
            t5.check_and_advance("stream-locksymlink", 1)

    def test_pae_prefix_is_standard_dssev1_and_signer_is_explicit(self) -> None:
        self.assertEqual(canonical_pae("t", b"abc"), b"DSSEv1 1 t 3 abc")
        with self.assertRaises(DsseVerificationError):
            sign_dsse_v3(
                payload_type="t",
                body={"a": 1},
                monotonic_epoch=1,
                alg="ssh-ed25519+ml-dsa-65",
                cipher_suite="hybrid-mlkem768-x25519-mldsa65-sha256",
                ssh_key_id="k",
                ssh_private_key_path=self.key_path,
                pq_key_id="pq",
                pq_alg="ml-dsa-65",
                pq_signer=cast(Callable[[str, str, str, bytes], str], "not-callable"),
            )
        with self.assertRaises(DsseVerificationError):
            sign_dsse_v3(
                payload_type="t",
                body=cast(dict, ["not", "an", "object"]),
                monotonic_epoch=1,
                alg="ssh-ed25519+ml-dsa-65",
                cipher_suite="hybrid-mlkem768-x25519-mldsa65-sha256",
                ssh_key_id="k",
                ssh_private_key_path=self.key_path,
                pq_key_id="pq",
                pq_alg="ml-dsa-65",
                pq_signer=_test_only_pq_signer,
            )


if __name__ == "__main__":
    unittest.main()