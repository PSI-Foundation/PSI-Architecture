// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

// Package policyguard enforces SEC-BOUND-0001 argv-only execution and
// chk_no_llm_verified_promotion epistemic firewall invariants.
package policyguard

import (
	"fmt"
	"strings"
)

var forbiddenBinaries = map[string]struct{}{
	"sh":             {},
	"bash":           {},
	"zsh":            {},
	"fish":           {},
	"dash":           {},
	"ksh":            {},
	"cmd":            {},
	"cmd.exe":        {},
	"powershell":     {},
	"powershell.exe": {},
	"pwsh":           {},
	"pwsh.exe":       {},
	"sudo":           {},
}

var forbiddenShellChars = []struct {
	ch   rune
	repr string
}{
	{'|', "'|'"},
	{'&', "'&'"},
	{';', "';'"},
	{'$', "'$'"},
	{'`', "'`'"},
	{'<', "'<'"},
	{'>', "'>'"},
	{'\n', "'\\n'"},
	{'\r', "'\\r'"},
	{'\x00', "'\\x00'"},
}

var nonAuthoritativeActors = map[string]struct{}{
	"llm":       {},
	"ai":        {},
	"agent":     {},
	"heuristic": {},
	"model":     {},
}

func baseNameCrossOS(p string) string {
	idxSlash := strings.LastIndexByte(p, '/')
	idxBack := strings.LastIndexByte(p, '\\')
	idx := idxSlash
	if idxBack > idx {
		idx = idxBack
	}
	if idx >= 0 {
		return p[idx+1:]
	}
	return p
}

// ValidateArgvTokens rejects empty argv arrays, shell interpreters, sudo, and shell metacharacters.
func ValidateArgvTokens(argv []string) (bool, string) {
	if len(argv) == 0 {
		return false, "LOCAL_POLICY_DENIED: empty argv array"
	}
	head := strings.ToLower(baseNameCrossOS(argv[0]))
	if _, blocked := forbiddenBinaries[head]; blocked {
		return false, fmt.Sprintf("LOCAL_POLICY_DENIED: forbidden binary '%s'", head)
	}
	for _, tok := range argv {
		if tok == "" {
			return false, "LOCAL_POLICY_DENIED: invalid empty token"
		}
		for _, bad := range forbiddenShellChars {
			if strings.ContainsRune(tok, bad.ch) {
				return false, fmt.Sprintf("LOCAL_POLICY_DENIED: shell metacharacter %s", bad.repr)
			}
		}
	}
	return true, "ALLOW"
}

// EvaluatePromotionClaim blocks non-authoritative actors from promoting state to VERIFIED.
func EvaluatePromotionClaim(actor, claimedStatus string) (bool, string) {
	normActor := strings.ToLower(strings.TrimSpace(actor))
	normStatus := strings.ToUpper(strings.TrimSpace(claimedStatus))
	if normStatus == "VERIFIED" {
		if _, blocked := nonAuthoritativeActors[normActor]; blocked {
			return false, fmt.Sprintf(
				"LOCAL_POLICY_DENIED: chk_no_llm_verified_promotion blocks %s promotion to VERIFIED",
				normActor,
			)
		}
	}
	return true, "ALLOW"
}
