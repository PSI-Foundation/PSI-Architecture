// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

package policyguard

import (
	"strings"
	"testing"
)

func TestValidateArgvTokens(t *testing.T) {
	if ok, _ := ValidateArgvTokens([]string{"git", "status", "--porcelain=v1"}); !ok {
		t.Fatal("expected clean git argv to pass")
	}
	badCases := [][]string{
		{},
		{"/bin/bash", "-c", "id"},
		{`C:\Windows\System32\cmd.exe`, "/c", "dir"},
		{"sudo", "id"},
		{"git", "status;id"},
		{"python3", "-c", "print(1)|cat"},
	}
	for _, tc := range badCases {
		if ok, reason := ValidateArgvTokens(tc); ok || !strings.HasPrefix(reason, "LOCAL_POLICY_DENIED:") {
			t.Fatalf("expected denial for %v, got ok=%v reason=%q", tc, ok, reason)
		}
	}
}

func TestEvaluatePromotionClaim(t *testing.T) {
	for _, actor := range []string{"llm", "AI", " agent ", "heuristic", "model"} {
		if ok, _ := EvaluatePromotionClaim(actor, "verified"); ok {
			t.Fatalf("expected actor %q VERIFIED promotion to be blocked", actor)
		}
	}
	if ok, _ := EvaluatePromotionClaim("deterministic_watcher", "VERIFIED"); !ok {
		t.Fatal("expected deterministic_watcher VERIFIED promotion to pass")
	}
}
