<!--
SPDX-FileCopyrightText: 2026 Guild Technology Solutions
SPDX-License-Identifier: CC-BY-4.0
-->

# Agent Profiles Blueprint (PSI Blueprint)

**Status:** Blueprint for readers and integrators. This document is descriptive and contains **zero Tier 2 source code**. It is a CC-BY-4.0 architecture note, not a runtime, deployment, or security-control replacement.

The Agent-Profiles-Public repository publishes profile manifests and governance scaffolding. Installable bundles are distributed under **FSL-1.1-ALv2**; this blueprint is **CC-BY-4.0** and carries no profile code. The canonical installable source is the public GitHub repository [`GannoK/Agent-Profiles-Public`](https://github.com/GannoK/Agent-Profiles-Public), where the FSL-1.1-ALv2 bundles and profile tooling are published.

## 1. Sanitized public tree

```
Agent-Profiles-Public/
├── AGENTS.md
├── CONTRIBUTING.md
├── .gitignore
├── NOTICE
├── README.md
├── REUSE.toml
├── LICENSES/
│   ├── CC-BY-4.0.txt
│   └── FSL-1.1-ALv2.txt
├── schemas/
│   └── hikari_hermes_profile.v1.schema.json
├── security/
│   ├── SECURITY_BOUNDARIES.md
│   └── security_profile.yaml
├── tools/
│   ├── scan_redaction.py
│   └── validate_profiles.py
├── hermes/profiles/
│   ├── psi-arch.json
│   ├── psi-assurance.json
│   ├── psi-design.json
│   ├── psi-librarian.json
│   ├── psi-ops.json
│   ├── psi-reception.json
│   ├── psi-research.json
│   ├── psi-review.json
│   ├── psi-sec-audit.json
│   ├── psi-steward.json
│   └── psi-triage.json
└── hikari/profiles/
    ├── psi-arch.json
    ├── psi-assurance.json
    ├── psi-design.json
    ├── psi-librarian.json
    ├── psi-ops.json
    ├── psi-reception.json
    ├── psi-research.json
    ├── psi-review.json
    ├── psi-sec-audit.json
    ├── psi-steward.json
    └── psi-triage.json
```

The tree is sanitized: host paths, credentials, environment files, and personal identifiers are omitted. Profile manifests are declarative; they do not embed secrets, tokens, or `0600` stores. The `hikari_hermes_profile.v1.schema.json` is the validation boundary for a profile's structure, boundaries, and prohibited fields.

## 2. Eleven roles: responsibility and non-authority

| Role | Responsibility | Non-authority (must not) |
| :--- | :--- | :--- |
| **psi-arch** | Architecture decisions, ADRs, and cross-package boundary design. | Approve security exceptions; push, tag, or edit GitHub metadata; read secrets or frozen holds. |
| **psi-assurance** | Verification evidence, gate records, and audit completeness. | Waive a gate; alter a canonical worktree; grant release authority. |
| **psi-design** | UI/UX, design system, and accessible interaction patterns. | Change production secrets or credential permissions; merge without review. |
| **psi-librarian** | Documentation, knowledge curation, and provenance metadata. | Edit canonical repository content without review; write memory or canonical notes. |
| **psi-ops** | Runbooks, operational procedures, and service configuration. | Restart, cut over, or probe live shared services; edit locked configs. |
| **psi-reception** | Inbound intake, triage routing, and non-sensitive message handling. | Promise outcomes, accept secrets, or perform privileged actions. |
| **psi-research** | Research synthesis, source capture, and reproducible briefs. | Publish or distribute without review; access live systems or held data. |
| **psi-review** | Code, schema, and documentation review against the contract. | Approve merges, bypass gates, or alter review evidence. |
| **psi-sec-audit** | Security posture, exposure, and boundary testing. | Exploit systems, read credentials, or edit frozen holds; access `.hikari-local`. |
| **psi-steward** | Stewardship, release coordination, and repository hygiene. | Push, tag, or edit GitHub metadata; modify `LICENSE-DOCS`, `NOTICE`, or `REUSE.toml` without authority. |
| **psi-triage** | Issue triage, labeling, and prioritization. | Close issues, merge changes, or act on user secrets. |

The matrix is a governance baseline, not a substitute for an ADR, a signed handoff, or an explicit human approval. A role may request an action; it does not self-authorize it.

## 3. Installable bundles and validation

Installable FSL-1.1-ALv2 bundles are published in [`GannoK/Agent-Profiles-Public`](https://github.com/GannoK/Agent-Profiles-Public). Consumers should validate a bundle before use:

1. `tools/validate_profiles.py` — structural validation against `hikari_hermes_profile.v1.schema.json`, including boundaries and prohibited fields.
2. `tools/scan_redaction.py` — redaction and host-path scan for profiles and documentation.
3. `security/SECURITY_BOUNDARIES.md` and `security/security_profile.yaml` — boundary and secret-posture rules; read-only before any mutation.

A profile that fails validation, contains a credential or host path, or conflicts with a locked boundary is rejected before it is installed. Profiles are never executable code: they are declarative manifests consumed by a harness, not runtime services.