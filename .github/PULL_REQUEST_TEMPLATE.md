<!--
SPDX-FileCopyrightText: 2026 Guild Technology Solutions
SPDX-License-Identifier: Apache-2.0
-->
## Summary

Describe the bounded Tier 1A specification, schema, or governance change and the `SEC-BOUND-*` / `ADR-IP-0001` rule it satisfies.

## Pre-Merge Verification Checklist

- [ ] **Inbound GTS CLA / Ownership (`ADR-IP-0001`):** I confirm this contribution is either authored by Guild Technology Solutions or covered by an active signed GTS Contributor License Agreement (bare DCO sign-off alone does not substitute for a GTS CLA).
- [ ] **FSFE REUSE v3.3 & Security Profile:** `python3 -B tools/validate_security_profile.py --repo-root . --require-reuse-cli` and `reuse lint` pass with zero warnings.
- [ ] **Schema, Contract & Offline Tests (Gate C):** `schemas/` and `gts_psi/schemas/` match identically, Draft 2020-12 objects enforce `additionalProperties: false`, and both `python3 -B -m pytest -p no:cacheprovider -q` and `go test ./...` pass offline (`GOPROXY=off`) with automated tests covering new functionality.
- [ ] **Claim-Language & Hygiene Audit:** Uses strictly permitted claim tiers (*Aligned With*, *Mechanically Verified*, *Implements* — never unaccredited *Certified*) and introduces zero internal workstation paths or cloud telemetry.
