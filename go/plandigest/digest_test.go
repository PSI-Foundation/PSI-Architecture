// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

package plandigest

import "testing"

func TestCanonicalASCIIJSONAndDigest(t *testing.T) {
	payload := map[string]any{
		"z_view":  "## Run Receipt — `GTS-01` (`PASS`)",
		"a_flags": []string{"--json", "a<b&c>d"},
		"count":   3,
	}
	gotBytes, err := CanonicalASCIIJSON(payload)
	if err != nil {
		t.Fatalf("CanonicalASCIIJSON failed: %v", err)
	}
	want := `{"a_flags":["--json","a<b&c>d"],"count":3,"z_view":"## Run Receipt \u2014 ` + "`GTS-01` (`PASS`)" + `"}`
	if string(gotBytes) != want {
		t.Fatalf("canonical mismatch:\n got: %s\nwant: %s", string(gotBytes), want)
	}
	digest, err := ComputePlanDigest(payload)
	if err != nil || len(digest) != 64 {
		t.Fatalf("unexpected digest=%q err=%v", digest, err)
	}
}
