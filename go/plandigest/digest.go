// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

// Package plandigest computes canonical ASCII sorted-key JSON SHA-256 digests
// bit-identical to Python json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True).
package plandigest

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"unicode/utf16"
	"unicode/utf8"
)

// CanonicalASCIIJSON serializes v with sorted map keys, no whitespace separators,
// literal '<', '>', '&', and lowercase \uXXXX escapes for non-ASCII runes.
func CanonicalASCIIJSON(v any) ([]byte, error) {
	var raw bytes.Buffer
	enc := json.NewEncoder(&raw)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	trimmed := bytes.TrimRight(raw.Bytes(), "\n")
	var out bytes.Buffer
	out.Grow(len(trimmed))
	for len(trimmed) > 0 {
		r, size := utf8.DecodeRune(trimmed)
		if r == utf8.RuneError && size == 1 {
			return nil, fmt.Errorf("invalid utf-8 byte 0x%02x", trimmed[0])
		}
		trimmed = trimmed[size:]
		if r <= 0x7f {
			out.WriteByte(byte(r))
			continue
		}
		if r <= 0xffff {
			fmt.Fprintf(&out, "\\u%04x", r)
		} else {
			r1, r2 := utf16.EncodeRune(r)
			fmt.Fprintf(&out, "\\u%04x\\u%04x", r1, r2)
		}
	}
	return out.Bytes(), nil
}

// ComputePlanDigest returns the 64-character lowercase hex SHA-256 over CanonicalASCIIJSON(v).
func ComputePlanDigest(v any) (string, error) {
	canon, err := CanonicalASCIIJSON(v)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(canon)
	return hex.EncodeToString(sum[:]), nil
}
