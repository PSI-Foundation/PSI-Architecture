# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: Apache-2.0
"""Reference framing, inspection, and verification for PQC-agile ``.xrd`` v2 bundles.

Layout (big-endian, see docs/spec/xrd_v2_pqc_agile_bundle.md):

Header (17 bytes)::

    offset  size  field
    0       4     magic b"XRD2"
    4       1     version 0x02
    5       1     suite (0x11 hybrid KEM + Ed25519, 0x12 dual Ed25519 + ML-DSA-65)
    6       1     compression (0x01 = zlib)
    7       1     flags (bit0 wrapped_key_present, bit1 dual_signature)
    8       2     wrapped_key_len (uint16)
    10      4     plain_len (uint32, 0 = unknown)

Body: the wrapped key when ``flags & 0x01``, then zlib-compressed plaintext.

Trailer: Ed25519 signature (64 bytes), uint16 ML-DSA-65 signature length (0 or
3309), then that signature. Trailer length is 66 for single-signature suites and
3375 for dual-signature suites.

Cryptographic primitives are injected through :class:`BundleVerifier` so the
framing, ceilings, suite agility, and verification order are deterministic and
testable without key material or network access. Verification follows the spec's
order and emits plaintext only after every check passes; failures raise typed
errors and never return partial plaintext.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass
from typing import Callable, Literal, Protocol, runtime_checkable

XRD2_MAGIC = b"XRD2"
XRD2_VERSION = 0x02
COMP_ZLIB = 0x01

SUITE_HYBRID_XWING = 0x11
SUITE_DUAL_SIGNATURE = 0x12

DEFAULT_MAX_PLAIN_BYTES = 16 * 1024 * 1024
MAX_WRAPPED_KEY_BYTES = 16 * 1024
ED25519_SIG_LEN = 64
AEAD_TAG_LEN = 16
MLDSA65_SIG_LEN = 3309

COMPOSITE_OUTER_TRAILER_LEN = ED25519_SIG_LEN + 2 + MLDSA65_SIG_LEN

HEADER_STRUCT = struct.Struct(">4sBBBHII")
HEADER_SIZE = HEADER_STRUCT.size

FLAG_WRAPPED_KEY = 0x01
FLAG_DUAL_SIGNATURE = 0x02

SUPPORTED_SUITES = frozenset({SUITE_HYBRID_XWING, SUITE_DUAL_SIGNATURE})
SUPPORTED_COMPRESSIONS = frozenset({COMP_ZLIB})

DecompressionLimitReason = Literal["invalid_max_plain_bytes", "payload_exceeds_max_plain_bytes"]


class XrdBundleError(Exception):
    """General bundle framing or contract error."""


class XrdSuiteUnsupportedError(XrdBundleError):
    """The bundle suite is not recognized by this verifier."""


class XrdDecompressionLimitError(XrdBundleError):
    """Plaintext expansion would exceed the configured ceiling."""

    def __init__(self, reason: DecompressionLimitReason, detail: str = "") -> None:
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


class XrdTamperDetectedError(XrdBundleError):
    """AEAD or signature verification failed."""


class XrdRollbackError(XrdBundleError):
    """A stale or superseded bundle pointer was presented."""


@dataclass(frozen=True)
class XrdBundleHeader:
    """Parsed and validated bundle header."""

    suite: int
    compression: int
    flags: int
    wrapped_key_len: int
    plain_len: int

    @property
    def has_wrapped_key(self) -> bool:
        return bool(self.flags & FLAG_WRAPPED_KEY)

    @property
    def dual_signature(self) -> bool:
        return bool(self.flags & FLAG_DUAL_SIGNATURE)


@runtime_checkable
class BundleVerifier(Protocol):
    """Cryptographic primitives required to verify a bundle."""

    def unwrap(self, wrapped_key: bytes) -> bytes: ...

    def aead_open(self, key: bytes, plaintext: bytes) -> bytes: ...

    def verify_signatures(
        self,
        message: bytes,
        ed25519_sig: bytes,
        mldsa_sig: bytes | None,
    ) -> bool: ...

    def check_rollback(self, outer_digest: bytes) -> None: ...


def _parse_header(bundle: bytes) -> tuple[XrdBundleHeader, bytes]:
    if len(bundle) < HEADER_SIZE:
        raise XrdBundleError("bundle_shorter_than_header")
    magic, version, suite, compression, flags, wrapped_key_len, plain_len = (
        HEADER_STRUCT.unpack_from(bundle, 0)
    )
    if magic != XRD2_MAGIC:
        raise XrdBundleError("bad_magic")
    if version != XRD2_VERSION:
        raise XrdBundleError(f"unsupported_version: {version:#04x}")
    if suite not in SUPPORTED_SUITES:
        raise XrdSuiteUnsupportedError(f"unsupported_suite: {suite:#04x}")
    if compression not in SUPPORTED_COMPRESSIONS:
        raise XrdBundleError(f"unsupported_compression: {compression:#04x}")
    if flags & ~(
        FLAG_WRAPPED_KEY | FLAG_DUAL_SIGNATURE
    ):
        raise XrdBundleError("unknown_header_flags")
    if flags & FLAG_WRAPPED_KEY:
        if wrapped_key_len == 0 or wrapped_key_len > MAX_WRAPPED_KEY_BYTES:
            raise XrdBundleError("invalid_wrapped_key_length")
    if flags & FLAG_DUAL_SIGNATURE and suite != SUITE_DUAL_SIGNATURE:
        raise XrdBundleError("dual_signature_flag_requires_dual_suite")
    if not (flags & FLAG_DUAL_SIGNATURE) and suite == SUITE_DUAL_SIGNATURE:
        raise XrdBundleError("dual_suite_requires_dual_signature_flag")
    return (
        XrdBundleHeader(
            suite=suite,
            compression=compression,
            flags=flags,
            wrapped_key_len=wrapped_key_len,
            plain_len=plain_len,
        ),
        bundle[HEADER_SIZE:],
    )


def parse_header(bundle: bytes) -> XrdBundleHeader:
    """Parse and validate a bundle header, returning just the header."""
    header, _ = _parse_header(bundle)
    return header


def _split_body(header: XrdBundleHeader, body: bytes) -> tuple[bytes, bytes]:
    offset = 0
    wrapped_key = b""
    if header.has_wrapped_key:
        if len(body) < header.wrapped_key_len:
            raise XrdBundleError("truncated_wrapped_key")
        wrapped_key = body[: header.wrapped_key_len]
        offset = header.wrapped_key_len
    return wrapped_key, body[offset:]


def _split_trailer(header: XrdBundleHeader, body: bytes) -> tuple[bytes, bytes, bytes | None]:
    mldsa_len = MLDSA65_SIG_LEN if header.dual_signature else 0
    trailer_len = ED25519_SIG_LEN + 2 + mldsa_len
    if len(body) < trailer_len:
        raise XrdBundleError("truncated_trailer")
    trailer = body[-trailer_len:]
    payload = body[:-trailer_len]
    ed25519_sig = trailer[:ED25519_SIG_LEN]
    (mldsa_len_field,) = struct.unpack(">H", trailer[ED25519_SIG_LEN : ED25519_SIG_LEN + 2])
    if mldsa_len_field != mldsa_len:
        raise XrdBundleError("trailer_signature_length_mismatch")
    mldsa_sig = trailer[ED25519_SIG_LEN + 2 :] if mldsa_len else None
    return payload, ed25519_sig, mldsa_sig


def inspect_bundle(bundle: bytes, *, max_plain_bytes: int = DEFAULT_MAX_PLAIN_BYTES) -> dict:
    """Return inspection metadata without decrypting or decompressing."""
    if max_plain_bytes <= 0:
        raise XrdDecompressionLimitError("invalid_max_plain_bytes")
    header, body = _parse_header(bundle)
    wrapped_key, compressed = _split_body(header, body)
    payload, ed25519_sig, mldsa_sig = _split_trailer(header, compressed)
    outer_digest = hashlib.sha256(header_bytes(header) + payload).hexdigest()
    return {
        "schema_version": "gts.hikari.xrd_bundle.v2",
        "suite": header.suite,
        "compression": header.compression,
        "flags": header.flags,
        "has_wrapped_key": header.has_wrapped_key,
        "dual_signature": header.dual_signature,
        "wrapped_key_len": len(wrapped_key),
        "compressed_len": len(payload),
        "claimed_plain_len": header.plain_len,
        "trailer_len": ED25519_SIG_LEN + 2 + (MLDSA65_SIG_LEN if header.dual_signature else 0),
        "outer_digest_sha256": outer_digest,
        "ed25519_sig_len": len(ed25519_sig),
        "mldsa_sig_len": len(mldsa_sig) if mldsa_sig else 0,
    }


def header_bytes(header: XrdBundleHeader) -> bytes:
    """Serialize a header back to its canonical 17-byte form."""
    return HEADER_STRUCT.pack(
        XRD2_MAGIC,
        XRD2_VERSION,
        header.suite,
        header.compression,
        header.flags,
        header.wrapped_key_len,
        header.plain_len,
    )


def decompress_bounded(
    compressed: bytes,
    *,
    max_plain_bytes: int = DEFAULT_MAX_PLAIN_BYTES,
) -> bytes:
    """Decompress zlib data under a hard incremental plaintext ceiling."""
    if max_plain_bytes <= 0:
        raise XrdDecompressionLimitError("invalid_max_plain_bytes")
    if not compressed:
        raise XrdBundleError("empty_compressed_body")
    decompressor = zlib.decompressobj()
    chunks: list[bytes] = []
    total = 0
    offset = 0
    chunk_size = 64 * 1024
    while offset < len(compressed):
        chunk = compressed[offset : offset + chunk_size]
        offset += chunk_size
        try:
            piece = decompressor.decompress(chunk, max_plain_bytes + 1 - total)
        except zlib.error as exc:
            raise XrdBundleError(f"inflate_failed: {exc}") from exc
        if piece:
            total += len(piece)
            if total > max_plain_bytes:
                raise XrdDecompressionLimitError(
                    "payload_exceeds_max_plain_bytes",
                    f"exceeded {max_plain_bytes} bytes",
                )
            chunks.append(piece)
        if decompressor.eof:
            break
    else:
        if not decompressor.eof:
            raise XrdBundleError("incomplete_compressed_stream")
    try:
        remainder = decompressor.flush()
    except zlib.error as exc:
        raise XrdBundleError(f"inflate_flush_failed: {exc}") from exc
    if remainder:
        total += len(remainder)
        if total > max_plain_bytes:
            raise XrdDecompressionLimitError(
                "payload_exceeds_max_plain_bytes",
                f"exceeded {max_plain_bytes} bytes",
            )
        chunks.append(remainder)
    return b"".join(chunks)


def build_bundle(
    *,
    suite: int,
    plaintext: bytes,
    wrapped_key: bytes,
    key: bytes,
    ed25519_sig: bytes,
    mldsa_sig: bytes | None = None,
    plain_len: int | None = None,
) -> bytes:
    """Assemble a v2 bundle with framing, zlib body, and the composite trailer."""
    if suite not in SUPPORTED_SUITES:
        raise XrdSuiteUnsupportedError(f"unsupported_suite: {suite:#04x}")
    if not wrapped_key or len(wrapped_key) > MAX_WRAPPED_KEY_BYTES:
        raise XrdBundleError("invalid_wrapped_key_length")
    if len(ed25519_sig) != ED25519_SIG_LEN:
        raise XrdBundleError("invalid_ed25519_signature_length")
    dual = suite == SUITE_DUAL_SIGNATURE
    if dual and mldsa_sig is None:
        raise XrdBundleError("dual_suite_requires_mldsa_signature")
    if not dual and mldsa_sig is not None:
        raise XrdBundleError("single_suite_rejects_mldsa_signature")
    if mldsa_sig is not None and len(mldsa_sig) != MLDSA65_SIG_LEN:
        raise XrdBundleError("invalid_mldsa_signature_length")

    compressed = zlib.compress(plaintext)
    flags = FLAG_WRAPPED_KEY | (FLAG_DUAL_SIGNATURE if dual else 0)
    header = XrdBundleHeader(
        suite=suite,
        compression=COMP_ZLIB,
        flags=flags,
        wrapped_key_len=len(wrapped_key),
        plain_len=len(plaintext) if plain_len is None else plain_len,
    )
    trailer = ed25519_sig + struct.pack(">H", len(mldsa_sig) if mldsa_sig else 0)
    if mldsa_sig:
        trailer += mldsa_sig
    return header_bytes(header) + wrapped_key + compressed + trailer


def verify_bundle(
    bundle: bytes,
    verifier: BundleVerifier,
    *,
    max_plain_bytes: int = DEFAULT_MAX_PLAIN_BYTES,
) -> bytes:
    """Verify a bundle in spec order and return plaintext only on full success.

    Order: header parse, key-commitment via unwrap, bounded decompression, AEAD
    open, signature verification, rollback/supersession check. Any failure raises
    a typed error and yields no plaintext.
    """
    if max_plain_bytes <= 0:
        raise XrdDecompressionLimitError("invalid_max_plain_bytes")

    header, body = _parse_header(bundle)
    wrapped_key, compressed = _split_body(header, body)
    payload, ed25519_sig, mldsa_sig = _split_trailer(header, compressed)

    # 1-3: unwrap (also enforces the wrapped-key ceiling at parse time).
    key = verifier.unwrap(wrapped_key) if header.has_wrapped_key else b""

    # 4: bounded decompression before any authentication.
    candidate = decompress_bounded(payload, max_plain_bytes=max_plain_bytes)

    # 5: AEAD-open and authenticate the plaintext.
    plaintext = verifier.aead_open(key, candidate) if header.has_wrapped_key else candidate

    # 6: signatures over the canonical outer digest (header + authenticated body).
    outer_digest = hashlib.sha256(header_bytes(header) + payload).digest()
    if not verifier.verify_signatures(outer_digest, ed25519_sig, mldsa_sig):
        raise XrdTamperDetectedError("signature_verification_failed")

    # 7: rollback/supersession.
    verifier.check_rollback(outer_digest)

    # 8: emit only now.
    if header.plain_len and len(plaintext) != header.plain_len:
        raise XrdTamperDetectedError("plaintext_length_mismatch")
    return plaintext