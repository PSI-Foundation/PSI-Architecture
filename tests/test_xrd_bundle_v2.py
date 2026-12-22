# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Tests for the reference .xrd v2 bundle framing, limits, and verification order."""

from __future__ import annotations

import pytest

from gts_psi.xrd_bundle_v2 import (
    AEAD_TAG_LEN,
    COMPOSITE_OUTER_TRAILER_LEN,
    DEFAULT_MAX_PLAIN_BYTES,
    ED25519_SIG_LEN,
    FLAG_DUAL_SIGNATURE,
    FLAG_WRAPPED_KEY,
    HEADER_SIZE,
    MLDSA65_SIG_LEN,
    MAX_WRAPPED_KEY_BYTES,
    SUITE_DUAL_SIGNATURE,
    SUITE_HYBRID_XWING,
    XrdBundleError,
    XrdDecompressionLimitError,
    XrdRollbackError,
    XrdSuiteUnsupportedError,
    XrdTamperDetectedError,
    build_bundle,
    decompress_bounded,
    inspect_bundle,
    parse_header,
    verify_bundle,
)

assert COMPOSITE_OUTER_TRAILER_LEN == ED25519_SIG_LEN + 2 + MLDSA65_SIG_LEN
assert HEADER_SIZE == 17
assert AEAD_TAG_LEN == 16
assert ED25519_SIG_LEN == 64
assert MLDSA65_SIG_LEN == 3309
assert MAX_WRAPPED_KEY_BYTES == 16_384
assert DEFAULT_MAX_PLAIN_BYTES == 16 * 1024 * 1024


class FakeVerifier:
    def __init__(
        self,
        *,
        valid_signature: bool = True,
        rollback_ok: bool = True,
        fail_open: bool = False,
        open_override: bytes | None = None,
    ) -> None:
        self.valid_signature = valid_signature
        self.rollback_ok = rollback_ok
        self.fail_open = fail_open
        self.open_override = open_override
        self.calls: list[tuple[str, object]] = []

    def unwrap(self, wrapped_key: bytes) -> bytes:
        self.calls.append(("unwrap", len(wrapped_key)))
        return b"fake-key"

    def aead_open(self, key: bytes, plaintext: bytes) -> bytes:
        self.calls.append(("aead_open", len(plaintext)))
        if self.fail_open:
            raise XrdTamperDetectedError("aead_authentication_failed")
        if self.open_override is not None:
            return self.open_override
        return plaintext

    def verify_signatures(
        self,
        message: bytes,
        ed25519_sig: bytes,
        mldsa_sig: bytes | None,
    ) -> bool:
        self.calls.append(("verify_signatures", bool(mldsa_sig)))
        return self.valid_signature

    def check_rollback(self, outer_digest: bytes) -> None:
        self.calls.append(("check_rollback", outer_digest.hex()[:8]))
        if not self.rollback_ok:
            raise XrdRollbackError("stale_pointer")


def make_bundle(
    plaintext: bytes,
    *,
    suite: int = SUITE_HYBRID_XWING,
    wrapped_key: bytes = b"wrapped-key-material",
    ed25519_sig: bytes | None = None,
    mldsa_sig: bytes | None = None,
) -> bytes:
    if ed25519_sig is None:
        ed25519_sig = b"\x01" * ED25519_SIG_LEN
    if suite == SUITE_DUAL_SIGNATURE and mldsa_sig is None:
        mldsa_sig = b"\x02" * MLDSA65_SIG_LEN
    return build_bundle(
        suite=suite,
        plaintext=plaintext,
        wrapped_key=wrapped_key,
        key=b"unused",
        ed25519_sig=ed25519_sig,
        mldsa_sig=mldsa_sig,
    )


def test_header_roundtrip_and_constants() -> None:
    bundle = make_bundle(b"hello xrd")
    header = parse_header(bundle)
    assert header.suite == SUITE_HYBRID_XWING
    assert header.compression == 0x01
    assert header.has_wrapped_key is True
    assert header.dual_signature is False
    assert len(bundle) > HEADER_SIZE


def test_inspect_bundle_reports_sizes_and_digest() -> None:
    bundle = make_bundle(b"inspect me" * 10)
    info = inspect_bundle(bundle)
    assert info["suite"] == SUITE_HYBRID_XWING
    assert info["has_wrapped_key"] is True
    assert info["dual_signature"] is False
    assert info["claimed_plain_len"] == len("inspect me" * 10)
    assert info["trailer_len"] == ED25519_SIG_LEN + 2
    assert len(info["outer_digest_sha256"]) == 64
    assert info["wrapped_key_len"] == len(b"wrapped-key-material")


def test_inspect_bundle_dual_signature_trailer_length() -> None:
    bundle = make_bundle(b"dual", suite=SUITE_DUAL_SIGNATURE)
    info = inspect_bundle(bundle)
    assert info["dual_signature"] is True
    assert info["trailer_len"] == COMPOSITE_OUTER_TRAILER_LEN
    assert info["mldsa_sig_len"] == MLDSA65_SIG_LEN


def test_inspect_bundle_rejects_bad_magic_and_version() -> None:
    with pytest.raises(XrdBundleError, match="bad_magic"):
        parse_header(b"NOPE" + b"\x00" * 32)
    with pytest.raises(XrdBundleError, match="unsupported_version"):
        parse_header(b"XRD2\x03" + b"\x00" * 32)


def test_inspect_bundle_rejects_unknown_suite() -> None:
    with pytest.raises(XrdSuiteUnsupportedError):
        parse_header(b"XRD2\x02\x99\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00")


def test_decompress_bounded_roundtrip_and_limit() -> None:
    import zlib

    payload = b"abc" * 1000
    assert decompress_bounded(zlib.compress(payload), max_plain_bytes=10_000) == payload
    with pytest.raises(XrdDecompressionLimitError) as excinfo:
        decompress_bounded(zlib.compress(b"A" * 200_000), max_plain_bytes=1024)
    assert excinfo.value.reason == "payload_exceeds_max_plain_bytes"


def test_decompress_bounded_rejects_invalid_ceiling_and_empty() -> None:
    import zlib

    with pytest.raises(XrdDecompressionLimitError) as excinfo:
        decompress_bounded(zlib.compress(b"x"), max_plain_bytes=0)
    assert excinfo.value.reason == "invalid_max_plain_bytes"
    with pytest.raises(XrdBundleError, match="empty_compressed_body"):
        decompress_bounded(b"")


def test_build_bundle_rejects_bad_signature_and_key_lengths() -> None:
    with pytest.raises(XrdBundleError, match="invalid_ed25519_signature_length"):
        build_bundle(
            suite=SUITE_HYBRID_XWING,
            plaintext=b"x",
            wrapped_key=b"wk",
            key=b"k",
            ed25519_sig=b"short",
        )
    with pytest.raises(XrdBundleError, match="invalid_wrapped_key_length"):
        build_bundle(
            suite=SUITE_HYBRID_XWING,
            plaintext=b"x",
            wrapped_key=b"",
            key=b"k",
            ed25519_sig=b"\x00" * ED25519_SIG_LEN,
        )
    with pytest.raises(XrdBundleError, match="dual_suite_requires_mldsa_signature"):
        build_bundle(
            suite=SUITE_DUAL_SIGNATURE,
            plaintext=b"x",
            wrapped_key=b"wk",
            key=b"k",
            ed25519_sig=b"\x00" * ED25519_SIG_LEN,
        )
    with pytest.raises(XrdBundleError, match="single_suite_rejects_mldsa_signature"):
        build_bundle(
            suite=SUITE_HYBRID_XWING,
            plaintext=b"x",
            wrapped_key=b"wk",
            key=b"k",
            ed25519_sig=b"\x00" * ED25519_SIG_LEN,
            mldsa_sig=b"\x00" * MLDSA65_SIG_LEN,
        )


def test_verify_bundle_happy_path_order() -> None:
    verifier = FakeVerifier()
    plaintext = b"verified payload"
    result = verify_bundle(make_bundle(plaintext), verifier)
    assert result == plaintext
    assert [call[0] for call in verifier.calls] == [
        "unwrap",
        "aead_open",
        "verify_signatures",
        "check_rollback",
    ]


def test_verify_bundle_dual_signature_passes_mldsa_flag() -> None:
    verifier = FakeVerifier()
    result = verify_bundle(make_bundle(b"dual ok", suite=SUITE_DUAL_SIGNATURE), verifier)
    assert result == b"dual ok"
    assert ("verify_signatures", True) in verifier.calls


def test_verify_bundle_unsupported_suite_short_circuits() -> None:
    verifier = FakeVerifier()
    with pytest.raises(XrdSuiteUnsupportedError):
        verify_bundle(make_bundle(b"x", suite=0x99), verifier)
    assert verifier.calls == []


def test_verify_bundle_decompression_limit_before_authentication() -> None:
    verifier = FakeVerifier()
    bomb = make_bundle(b"A" * 200_000)
    with pytest.raises(XrdDecompressionLimitError):
        verify_bundle(bomb, verifier, max_plain_bytes=1024)
    assert [call[0] for call in verifier.calls] == ["unwrap"]


def test_verify_bundle_tamper_in_aead_blocks_output() -> None:
    verifier = FakeVerifier(fail_open=True)
    with pytest.raises(XrdTamperDetectedError):
        verify_bundle(make_bundle(b"secret"), verifier)
    assert all(call[0] != "check_rollback" for call in verifier.calls)


def test_verify_bundle_tampered_signature_blocks_rollback() -> None:
    verifier = FakeVerifier(valid_signature=False)
    with pytest.raises(XrdTamperDetectedError):
        verify_bundle(make_bundle(b"secret"), verifier)
    assert all(call[0] != "check_rollback" for call in verifier.calls)


def test_verify_bundle_rollback_failure() -> None:
    verifier = FakeVerifier(rollback_ok=False)
    with pytest.raises(XrdRollbackError):
        verify_bundle(make_bundle(b"secret"), verifier)


def test_verify_bundle_plaintext_length_mismatch_is_tamper() -> None:
    verifier = FakeVerifier(open_override=b"short")
    with pytest.raises(XrdTamperDetectedError, match="plaintext_length_mismatch"):
        verify_bundle(make_bundle(b"a much longer plaintext"), verifier)


def test_build_bundle_preserves_plain_len_claim() -> None:
    bundle = build_bundle(
        suite=SUITE_HYBRID_XWING,
        plaintext=b"abc",
        wrapped_key=b"wk",
        key=b"k",
        ed25519_sig=b"\x00" * ED25519_SIG_LEN,
        plain_len=3,
    )
    assert inspect_bundle(bundle)["claimed_plain_len"] == 3
    assert verify_bundle(bundle, FakeVerifier()) == b"abc"