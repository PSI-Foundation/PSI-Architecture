// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

package contracts

import (
	"bytes"
	"encoding/json"
	"reflect"
	"testing"
)

func FuzzRebAttemptStrictJSON(f *testing.F) {
	f.Add([]byte(`{"attempt_index":0,"gate_a_passed":true,"gate_b_passed":true,"gate_c_passed":true,"gate_d_passed":false,"policy_verdict":"ALLOW","diff_sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","error_trace_tokens":12,"immutable_tests_verified_post_run":true}`))
	f.Add([]byte(`{"attempt_index":1,"unexpected_extra_key":true}`))
	f.Add([]byte(`{}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		dec := json.NewDecoder(bytes.NewReader(data))
		dec.DisallowUnknownFields()
		var first RebAttemptV1
		if err := dec.Decode(&first); err != nil {
			return
		}
		out, err := json.Marshal(first)
		if err != nil {
			t.Fatalf("json.Marshal failed on decoded RebAttemptV1: %v", err)
		}
		dec2 := json.NewDecoder(bytes.NewReader(out))
		dec2.DisallowUnknownFields()
		var second RebAttemptV1
		if err := dec2.Decode(&second); err != nil {
			t.Fatalf("round-trip strict decode failed: %v", err)
		}
		if !reflect.DeepEqual(first, second) {
			t.Fatalf("round-trip mismatch: %+v != %+v", first, second)
		}
	})
}

func FuzzDoctorAndContextMaskJSON(f *testing.F) {
	f.Add([]byte(`{"ok":true,"require_ollama":false,"checks":{"loopback":"pass"},"wildcard_loopback_leaks":[{"address":"0.0.0.0","family":"tcp4","port":8080,"state":"LISTEN"}]}`))
	f.Add([]byte(`{"unit_id":"u1","group":"seg3","writer_kind":"watcher","source_rank":"VERIFIED_LIVE_STATE","content":"ok"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var doc DoctorReportV1
		if json.Unmarshal(data, &doc) == nil {
			_, _ = json.Marshal(doc)
		}
		var unit XrdContextMaskUnitV1
		if json.Unmarshal(data, &unit) == nil {
			_, _ = json.Marshal(unit)
		}
	})
}
