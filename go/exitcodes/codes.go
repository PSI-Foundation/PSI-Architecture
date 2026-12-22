// SPDX-FileCopyrightText: 2026 Guild Technology Solutions
// SPDX-License-Identifier: Apache-2.0

// Package exitcodes defines the deterministic DEV-CLI-01 process exit codes 0..5.
package exitcodes

const (
	ExitOK               = 0
	ExitRuntimeIO        = 1
	ExitUsage            = 2
	ExitValidationPolicy = 3
	ExitStateConflict    = 4
	ExitGateLocked       = 5
)
