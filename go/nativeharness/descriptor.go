// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

// Package nativeharness validates gts.hikari.native_harness.v1 descriptors
// with 1:1 parity against gts_psi/xrd_native_harness.py.
package nativeharness

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

const (
	SchemaVersion             = "gts.hikari.native_harness.v1"
	DefaultMaxPlainBytes      = 16 * 1024 * 1024
	DefaultMaxWrappedKeyBytes = 16 * 1024
)

var (
	FrozenHoldNames = []string{
		"F02",
		"F05",
		"F07",
		"F08",
		"native",
		"Hikari-Hermes-Pilot",
		"CODEX-UNREBASED-HOLD",
		"-recovery1",
	}
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
	suitePattern  = regexp.MustCompile(`^0x[0-9a-f]{2,4}$`)
	allowedKeys   = map[string]struct{}{
		"schema_version":      {},
		"harness_id":          {},
		"display_name":        {},
		"execution":           {},
		"boundaries":          {},
		"capability_pins":     {},
		"algorithmic_agility": {},
		"resource_limits":     {},
	}
)

// CheckFrozenHolds rejects any path containing a frozen forensic hold segment or '..' traversal.
func CheckFrozenHolds(paths ...string) []string {
	var violations []string
	for _, raw := range paths {
		norm := strings.ReplaceAll(raw, "\\", "/")
		parts := strings.Split(norm, "/")
		for _, p := range parts {
			if slices.Contains(FrozenHoldNames, p) {
				violations = append(violations, fmt.Sprintf("frozen forensic hold referenced: %q", raw))
				break
			}
		}
		if slices.Contains(parts, "..") {
			violations = append(violations, fmt.Sprintf("path traversal in frozen_hold_paths: %q", raw))
		}
	}
	return violations
}

// ValidateDescriptorBytes parses JSON with UseNumber and returns all contract violations.
func ValidateDescriptorBytes(raw []byte) []string {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var top any
	if err := dec.Decode(&top); err != nil {
		return []string{fmt.Sprintf("descriptor is not valid JSON: %v", err)}
	}
	desc, ok := top.(map[string]any)
	if !ok {
		return []string{"descriptor: top level must be an object"}
	}
	return ValidateDescriptorMap(desc)
}

// ValidateDescriptorMap checks all required fields, fail-closed booleans, pins, and bounds.
func ValidateDescriptorMap(desc map[string]any) []string {
	var errs []string
	if sv, _ := desc["schema_version"].(string); sv != SchemaVersion {
		errs = append(errs, fmt.Sprintf("schema_version must be %q", SchemaVersion))
	}
	if hid, _ := desc["harness_id"].(string); hid == "" {
		errs = append(errs, "harness_id must be a non-empty string")
	}

	execMap, ok := desc["execution"].(map[string]any)
	if !ok {
		errs = append(errs, "execution: must be an object")
	} else {
		if execMap["execution_mode"] != "hikari_native" {
			errs = append(errs, "execution.execution_mode must be 'hikari_native'")
		}
		for _, bcheck := range []struct {
			field string
			want  bool
		}{
			{"bundled_in_gts_release", false},
			{"default_enabled", false},
			{"out_of_process", true},
			{"loopback_only", true},
			{"allow_llm_verified_promotion", false},
			{"training_eligible", false},
		} {
			if got, ok := execMap[bcheck.field].(bool); !ok || got != bcheck.want {
				errs = append(errs, fmt.Sprintf("execution.%s must be %v", bcheck.field, bcheck.want))
			}
		}
	}

	boundMap, ok := desc["boundaries"].(map[string]any)
	if !ok {
		errs = append(errs, "boundaries: must be an object")
	} else {
		for _, bcheck := range []struct {
			field string
			want  bool
		}{
			{"stage_3_federation_enabled", false},
			{"training_unlocked", false},
			{"shell_interpolation", false},
		} {
			if got, ok := boundMap[bcheck.field].(bool); !ok || got != bcheck.want {
				errs = append(errs, fmt.Sprintf("boundaries.%s must be %v", bcheck.field, bcheck.want))
			}
		}
		if boundMap["argument_style"] != "argv_array" {
			errs = append(errs, "boundaries.argument_style must be 'argv_array'")
		}
		frozen, ok := boundMap["frozen_hold_paths"].([]any)
		if !ok {
			errs = append(errs, "boundaries.frozen_hold_paths must be an array")
		} else if len(frozen) > 0 {
			errs = append(errs, "boundaries.frozen_hold_paths must be empty for a standalone harness")
			for _, item := range frozen {
				if s, ok := item.(string); ok {
					errs = append(errs, CheckFrozenHolds(s)...)
				}
			}
		}
	}

	pins, ok := desc["capability_pins"].([]any)
	if !ok || len(pins) == 0 {
		errs = append(errs, "capability_pins must be a non-empty array")
	} else {
		for idx, rawPin := range pins {
			pinMap, ok := rawPin.(map[string]any)
			if !ok {
				errs = append(errs, fmt.Sprintf("capability_pins[%d]: must be an object", idx))
				continue
			}
			for _, f := range []string{"harness_id", "server_id", "capability_uri"} {
				if s, _ := pinMap[f].(string); s == "" {
					errs = append(errs, fmt.Sprintf("capability_pins[%d].%s must be a non-empty string", idx, f))
				}
			}
			dig, _ := pinMap["sha256_digest"].(string)
			if !digestPattern.MatchString(dig) {
				errs = append(errs, fmt.Sprintf("capability_pins[%d].sha256_digest must be 64 lowercase hex characters", idx))
			}
		}
	}

	agility, ok := desc["algorithmic_agility"].(map[string]any)
	if !ok {
		errs = append(errs, "algorithmic_agility: must be an object")
	} else {
		for _, f := range []string{"kem_suites", "signature_suites", "aead_suites"} {
			arr, ok := agility[f].([]any)
			if !ok || len(arr) == 0 {
				errs = append(errs, fmt.Sprintf("algorithmic_agility.%s must be a non-empty array", f))
				continue
			}
			for _, item := range arr {
				s, ok := item.(string)
				if !ok {
					errs = append(errs, fmt.Sprintf("algorithmic_agility.%s entries must be strings", f))
					continue
				}
				if f == "kem_suites" && !suitePattern.MatchString(s) {
					errs = append(errs, fmt.Sprintf("algorithmic_agility.kem_suites has malformed suite id %q", s))
				}
			}
		}
	}

	limits, ok := desc["resource_limits"].(map[string]any)
	if !ok {
		errs = append(errs, "resource_limits: must be an object")
	} else {
		checkIntBound := func(field string, hi int64) {
			v, exists := limits[field]
			if !exists {
				errs = append(errs, fmt.Sprintf("resource_limits.%s must be an integer", field))
				return
			}
			n, err := parseStrictInt64(v)
			if err != nil {
				errs = append(errs, fmt.Sprintf("resource_limits.%s must be an integer", field))
				return
			}
			if n < 1 || n > hi {
				errs = append(errs, fmt.Sprintf("resource_limits.%s out of bounds (1..%d)", field, hi))
			}
		}
		checkIntBound("max_plain_bytes", DefaultMaxPlainBytes)
		checkIntBound("max_wrapped_key_bytes", DefaultMaxWrappedKeyBytes)
	}

	var unknown []string
	for k := range desc {
		if _, ok := allowedKeys[k]; !ok {
			unknown = append(unknown, k)
		}
	}
	slices.Sort(unknown)
	if len(unknown) > 0 {
		errs = append(errs, fmt.Sprintf("unsupported descriptor fields: %s", strings.Join(unknown, ", ")))
	}
	return errs
}

func parseStrictInt64(v any) (int64, error) {
	switch val := v.(type) {
	case json.Number:
		return strconv.ParseInt(val.String(), 10, 64)
	case int:
		return int64(val), nil
	case int64:
		return val, nil
	default:
		return 0, fmt.Errorf("not an integer")
	}
}
