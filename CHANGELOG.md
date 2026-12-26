# Changelog — PSI-Architecture (`gts-psi`)

SPDX-FileCopyrightText: 2026 Guild Technology Solutions
SPDX-License-Identifier: CC-BY-4.0

All notable changes to the public PSI-Architecture export are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.0-beta.2] — 2026-12-26

### Added
- Achieved OpenSSF Best Practices Passing badge status (Project `#18730`) and embedded verified status badges in `README.md`.
- Added CodeQL SAST (`python`, `go`, `actions`), ADR-IP-0001 dependency-review airlock, Go contract fuzz tests, and Atheris Python schema fuzz harness.
- Added reproducible SLSA v1.2 build provenance and offline-verifiable Sigstore v0.3 bundle (`*.sigstore.json`) release automation in `.github/workflows/release.yml`.
- Established companion organization governance metadata repository (`PSI-Foundation/.github`) with FSFE REUSE v3.3 compliance.

### Changed
- Aligned `pyproject.toml` package version to PEP 440 `0.2.0b2` (corresponding to SemVer tag `v0.2.0-beta.2`) and updated development status classifier to Beta.
- Aligned `.github/PULL_REQUEST_TEMPLATE.md` Gate C checklist with `CONTRIBUTING.md` offline `pytest` and `go test` verification requirements.

### Security
- Hash-pinned all GitHub Actions CI/build/REUSE pip lockfiles (`--require-hashes`) and bumped `pytest` to `9.2.0` (`GHSA-6w46-j5rx-g56g`), raising `[project.optional-dependencies].test` floor to `pytest>=9.0.3,<10`.
- Enforced organization-wide 2FA, SHA-pinned GitHub Actions policy, and active branch/tag protection rulesets.

## [0.1.1] — 2026-12-24

### Added
- Public architecture pass: six-domain control-plane table, specification reading order, 21-schema catalog, offline quickstart, and a 2x2 preview of the four Hikari UI screenshots.
- Three ecosystem blueprints: `docs/ecosystem/hikari-reference-architecture.md`, `docs/ecosystem/psi-skills-architecture.md`, and `docs/ecosystem/psi-agent-profiles.md`.
- SHA-pinned GitHub supply chain: CI, Scorecard, Dependabot, issue templates, and a pull-request template.
- Durable Setup C exporter (`scripts/export_psi_architecture.py`) with fail-closed hygiene, schema-bundle checks, and detached `/tmp` verification under `unshare -rn`.
- Agent-Profiles-Public 11-role responsibility matrix and a three-tier skills-foundry posture (0555/0444 versus 0700/0600).

### Changed
- Root and package `LICENSE` replaced with verbatim Apache-2.0 text; `REUSE.toml` metadata updated to `PSI-Architecture`.
- Schema `$id` host normalized to `https://guildtechnologysolutions.com/schemas/psi/` across both schema bundles while preserving 21/21 byte-exact parity.
- Test fixtures scrubbed from workstation-local paths to neutral staging locations (`/workspace`, `/var/lib/psi`, and `psi-node-01`).
- `AGENTS.md`, `CONTRIBUTING.md`, and `SECURITY.md` re-branded to PSI-Foundation/PSI-Architecture while retaining the GTS CLA and `ADR-IP-0001`.
- `docs/architecture/psi-system-overview.md` rewritten as a vendor-neutral overview; `SECURITY_BOUNDARIES.md` cleaned of workstation paths and build-only overlay/scripts rows.

### Security
- Four-gate circuit breaker remains fail-closed with honest `preserved`, `failed`, or `unresolved` recording.
- Zero Tier 2 source code, secrets, workstation paths, or frozen forensic holds in the public tree.

## [0.1.0] — 2026-11-28

### Added
- Initial public export of Tier 1A schemas, schema loader, security-profile validator, four-gate circuit breaker, native harness contracts, and Go invariant checks.
- Security boundary topology, offline verification gates, and the `gts-psi` package metadata.
