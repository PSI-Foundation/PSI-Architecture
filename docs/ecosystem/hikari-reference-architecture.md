<!--
SPDX-FileCopyrightText: 2026 Guild Technology Solutions
SPDX-License-Identifier: CC-BY-4.0
-->

# Hikari Reference Architecture (PSI Blueprint)

**Status:** Blueprint for readers and integrators. This document is descriptive and contains **zero Tier 2 source code**. It is a CC-BY-4.0 architecture note, not a runtime, deployment, or security-control replacement.

This blueprint is the companion to the flagship [`README.md`](../../README.md) and the canonical six-domain specification [`PSI-CONTROL-PLANE-v1.md`](../spec/PSI-CONTROL-PLANE-v1.md). It explains how the PSI control plane sits above the five Hikari application packages, and what the four Hikari UI screens show in practice.

## 1. What the four screens show

| Screen | What it demonstrates | Preview |
| :--- | :--- | :--- |
| **Chat refractor context** | Scoped `xrd_context_mask.v1` projection, token budget, and the difference between a scoped capsule and a full context dump. | ![Chat refractor context](../screenshots/chat-refractor-context.png) |
| **Workbench advisory** | Planning-stage advisory and the read-only `invariants.v1` boundary before generation. | ![Workbench advisory](../screenshots/workbench-advisory.png) |
| **Operations triage spatial** | Triage lanes, evidence handoff, and escalation to the Gate Queue / Risk Register. | ![Operations triage spatial](../screenshots/operations-triage-spatial.png) |
| **System models & integrations** | Brain vs. Harness separation, capability pinning, and the loopback-only integration boundary. | ![System models and integrations](../screenshots/system-models-integrations.png) |

The screenshots are static UI captures shipped with this repository for documentation only. They contain no credentials, no `0600` stores, and no frozen forensic holds.

## 2. Six-pillar summary

The control plane isolates six persistent domains outside model weights. A model is not a PSI; weights are stateless compute, while the domains below carry identity, memory, planning, capability, verification, and audit continuity.

| # | Domain | Canonical contract | What the pillar guarantees |
| :-- | :--- | :--- | :--- |
| 1 | **Identity** | `org_scope_id`, Runtime/Release Authority | Operator identity and scope isolation; separate Runtime and Release Authority trust chains (`SEC-BOUND-0005`). |
| 2 | **Memory (Xrd Brain)** | `xrd_context_mask.v1`, `nodes`, `edges`, `instructions_registry`, `evidence_ledger`, `audit_history` | Deterministic H2/H3 extraction, scoped projections, and a normalized relational index. |
| 3 | **Planning** | `plan_digest_sha256`, `invariants.v1` | Deterministic Stage 2 decomposition anchored to a plan digest, with read-only invariants before code generation. |
| 4 | **Tools & Capabilities** | `capability_catalog.v1` | SHA-256 pinned capability registry separating cognitive Brains (`Ollama`, `vLLM`) from execution Harnesses (`Hikari-Runtime`, `Hermes`, `Kokoro`, quarantined Tier 3 workers). |
| 5 | **Verification** | Offline 4-Gate Circuit Breaker (Gates A–D) | Fail-closed validation before any working-tree promotion; no promotion on a failed gate. |
| 6 | **Audit** | `audit_history`, `reb_trajectory.v1` | Append-only history and signed trajectory bundles with SLSA v1.2 and Sigstore offline verification. |

The baseline open local loop—`xrd_context_mask.v1` → local Brain (`Ollama` / `vLLM`) → Loom PSDL + offline 4-Gate sandbox → `reb_trajectory.v1`—runs with **Tier 1A and Tier 1B** components. It does not require proprietary Tier 2 dependencies.

## 3. Sanitized five-package tree

The five Hikari application packages are shown at their top level. `gts-psi` is the sixth package and the subject of this repository; it is intentionally not nested in the Hikari product tree.

```
packages/
├── hikari-application/      # web (React/Next-style app), src, deploy, schemas, security, scripts, tests
├── hikari-core/             # apps, packages, docs, security
├── hikari-knowledge/        # Core-Project, docs, examples, go, schemas, sql, src, templates, tests, tools
├── hikari-obsidian-plugin/  # hikari-xrd-bridge
└── hikari-runtime/          # go, hikari_runtime, hikari_gae, hikari_gpu_pool, config, deploy, hardening, manifests, models, extensions
```

Every path above is a package boundary, not a host path. Installable dependencies, generated caches (`node_modules`, `__pycache__`, `.pytest_cache`, `.ruff_cache`), and credential stores are intentionally omitted.

## 4. Zero Tier 2 code

This blueprint contains no Tier 2 source, no proprietary model weights, and no Tier 3 worker implementation. Tier 2 may appear only as a named boundary in architecture prose or a compatibility note, never as executable code, vendored source, or a bundled artifact. The same rule applies to the four screenshots: they depict UI state, not internal Tier 2 logic.

For the licensing split and the Tier 1A / Tier 2 boundary, read:

- [`README.md`](../../README.md) — offline quickstart, schema catalog, and governance summary.
- [`SECURITY.md`](../../SECURITY.md) — reporting and security posture.
- [`CONTRIBUTING.md`](../../CONTRIBUTING.md) — CLA, `ADR-IP-0001`, and review expectations.
- [`PSI-CONTROL-PLANE-v1.md`](../spec/PSI-CONTROL-PLANE-v1.md) — canonical six-domain specification.