// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

package nativeharness

import "testing"

func TestValidateDescriptorPositiveAndNegative(t *testing.T) {
	valid := []byte(`{
	  "schema_version": "gts.hikari.native_harness.v1",
	  "harness_id": "hikari-native",
	  "execution": {
	    "execution_mode": "hikari_native",
	    "bundled_in_gts_release": false,
	    "default_enabled": false,
	    "out_of_process": true,
	    "loopback_only": true,
	    "allow_llm_verified_promotion": false,
	    "training_eligible": false
	  },
	  "boundaries": {
	    "stage_3_federation_enabled": false,
	    "training_unlocked": false,
	    "shell_interpolation": false,
	    "argument_style": "argv_array",
	    "frozen_hold_paths": []
	  },
	  "capability_pins": [{
	    "harness_id": "hikari-native",
	    "server_id": "local-runner",
	    "capability_uri": "psi://native/deterministic",
	    "sha256_digest": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	  }],
	  "algorithmic_agility": {
	    "kem_suites": ["0x11", "0x12"],
	    "signature_suites": ["ed25519", "ed25519+mldsa65"],
	    "aead_suites": ["chacha20-poly1305", "aes-256-gcm"]
	  },
	  "resource_limits": {
	    "max_plain_bytes": 16777216,
	    "max_wrapped_key_bytes": 16384
	  }
	}`)
	if errs := ValidateDescriptorBytes(valid); len(errs) != 0 {
		t.Fatalf("expected valid descriptor, got errors: %v", errs)
	}

	badHold := CheckFrozenHolds("/var/lib/gts-ai/F05/work", "linux-recovery1/../escape")
	if len(badHold) < 2 {
		t.Fatalf("expected frozen hold & traversal violations, got: %v", badHold)
	}
}
