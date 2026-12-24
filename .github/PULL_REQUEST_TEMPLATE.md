# SPDX-FileCopyrightText: 2026 Guild Technology Solutions
# SPDX-License-Identifier: CC-BY-4.0
# Thank you for contributing to PSI-Foundation/PSI-Architecture.
#
# Before opening a pull request:
# 1. Work in your assigned worktree; never push, tag, or edit GitHub metadata
#    unless the operator explicitly authorizes it (SEC-BOUND-0007).
# 2. Keep Tier 1A (code/schemas) Apache-2.0 and Tier 1B (docs/ADRs) CC-BY-4.0.
# 3. Never read, stage, or commit secrets, `.env` files, credential stores,
#    or frozen forensic holds (`F02`, `F05`, `F07`, `F08`, `native`,
#    `Hikari-Hermes-Pilot`).
# 4. Run the offline gate set: `go vet ./...`, `go test -v ./...`,
#    `pytest -q`, `validate_security_profile.py --require-reuse-cli`,
#    and `reuse lint` from the package root.
# 5. Keep 21/21 schema bundle parity when changing schemas.

## Checklist

- [ ] Tests, linters, and build pass locally (or in the detached clean room)
- [ ] `reuse lint` passes and SPDX headers/annotations are complete
- [ ] Schema bundle remains 21/21 byte-exact where applicable
- [ ] No secrets or workstation-local paths,
      or hostnames leaked into tracked files
- [ ] Docs updated for any public behavior or schema change
- [ ] No changes to frozen forensic holds or canonical repos outside the assigned worktree
- [ ] Commit message follows the repository convention and describes the slice

## Notes

- Security-sensitive changes: open a private draft or use the SECURITY.md channel
  before requesting review.
- Licensing questions: cite the governing `ADR-IP-0001` and the Tier 1A/1B scope.
