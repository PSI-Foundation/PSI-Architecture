// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

// Package contracts defines shared Tier 1A wire structs for doctor, REB receipts, and Xrd masks.
package contracts

// BuildVersion is injected at compile time via -ldflags="-X ...BuildVersion=...".
var BuildVersion = "v0.2.0-beta.2-dev"

type WildcardListenerLeak struct {
	Address string `json:"address"`
	Family  string `json:"family"`
	Port    int    `json:"port"`
	Source  string `json:"source,omitempty"`
	State   string `json:"state"`
}

type DoctorReportV1 struct {
	Checks                map[string]any         `json:"checks"`
	OK                    bool                   `json:"ok"`
	RequireOllama         bool                   `json:"require_ollama"`
	WildcardLoopbackLeaks []WildcardListenerLeak `json:"wildcard_loopback_leaks"`
}

// RebAttemptV1 mirrors the closed 9-key ATTEMPT_KEYS contract from reb_trajectory.v1.schema.json.
type RebAttemptV1 struct {
	AttemptIndex                   int    `json:"attempt_index"`
	GateAPassed                    bool   `json:"gate_a_passed"`
	GateBPassed                    bool   `json:"gate_b_passed"`
	GateCPassed                    bool   `json:"gate_c_passed"`
	GateDPassed                    bool   `json:"gate_d_passed"`
	PolicyVerdict                  string `json:"policy_verdict"`
	DiffSHA256                     string `json:"diff_sha256"`
	ErrorTraceTokens               int    `json:"error_trace_tokens"`
	ImmutableTestsVerifiedPostRun  bool   `json:"immutable_tests_verified_post_run"`
}

type XrdContextMaskUnitV1 struct {
	UnitID      string `json:"unit_id"`
	Group       string `json:"group"`
	WriterKind  string `json:"writer_kind"`
	SourceRank  string `json:"source_rank"`
	Content     string `json:"content,omitempty"`
}
