# Security Policy - gts-psi (Open Contracts & Validators)

## Scope & Governance

gts-psi distributes Tier 1A open JSON Schema 2020-12 contracts, specifications, and offline repository validators.

- **Governance Standard:** ADR-SEC-0000 (`gts.security.boundaries/v1.1`) and ADR-IP-0001 (TIER_1A_OPEN_CONTRACT - Apache-2.0 / CC-BY-4.0)
- **Owner:** Guild Technology Solutions

## Supported Versions

Security fixes are applied to the current maintained default branch and active release line. Frozen forensic holds and historical archive snapshots do not receive backports.

## Prohibited Repository Content

Never commit or expose:

- API keys, bearer tokens, passwords, session cookies, private keys, or recovery codes;
- Unencrypted personal, identity, financial, medical, or private corpus records;
- Live runtime databases, vector indexes, or workstation-specific absolute paths.

## Containment & Mutation Rules

- Read-only inspection and `shell=False` argument arrays are mandatory defaults (`SEC-BOUND-0001`).
- Frozen forensic holds (`F02`, `F05`, `F07`, `F08`, `native`, `Hikari-Hermes-Pilot`) and `CODEX-UNREBASED-HOLD` are excluded fail-closed.
- Canonical branch promotions require isolated worktree validation and explicit `SEC-BOUND-0007` operator approval.

## Reporting and Disclosure

If you discover a security vulnerability affecting this repository, report it privately via GitHub's [Security tab](https://github.com/PSI-Foundation/PSI-Architecture/security) using private vulnerability reporting when enabled. Non-sensitive schema, validation, or boundary defects may be reported through [GitHub Issues](https://github.com/PSI-Foundation/PSI-Architecture/issues).

### Vulnerability Response Timeline

- **Acknowledgment:** Maintainers aim to acknowledge receipt of a private vulnerability report within 3 business days.
- **Triage and Remediation:** Initial severity assessment and a remediation plan are targeted within 7 business days.
- **Coordinated Disclosure:** Please allow up to 90 days for coordinated disclosure, or until a verified fix is published, whichever comes first.
