# PSI-Architecture (`gts-psi`)

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/18730/badge)](https://www.bestpractices.dev/projects/18730)
[![CI](https://github.com/PSI-Foundation/PSI-Architecture/actions/workflows/ci.yml/badge.svg)](https://github.com/PSI-Foundation/PSI-Architecture/actions/workflows/ci.yml)
[![CodeQL](https://github.com/PSI-Foundation/PSI-Architecture/actions/workflows/codeql.yml/badge.svg)](https://github.com/PSI-Foundation/PSI-Architecture/actions/workflows/codeql.yml)

Personal Systems Intelligence — a vendor-neutral, offline-first control plane for memory, planning, tool authority, verification, and audit. this is simply one implementation of a PSI fail-closed infrastructure and network architecture, yours might be different in some ways, but can still hold compliancy within your own defined PSI. My PSI =/= Your PSI. They can be equal if you want or need it, but fundamentally in principle, they dont have to be, to be fully functional, unless you want to become a federated network and pool resources together. 

PSI-Architecture is the public Tier 1A Open Wire Contract & Governance export of the PSI project. It ships Apache-2.0 schemas, a strict JSON loader, a fail-closed security-profile validator, a native harness descriptor, and the documented four-gate verification circuit. It contains **zero Tier 2 source code**, no secrets, and no workstation-specific paths.

> **Compliance statement.** This project is *aligned with* the six-domain architecture and *mapped to* the wire contracts in `docs/spec/PSI-CONTROL-PLANE-v1.md`. Automated checks in this repository are *conformant* and *mechanically verified* only where they pass. This project does **not** claim *certified* status: no accredited external audit has been performed.

## Why a control plane

A model that is quantized or has abliterated weights is not a PSI. Neural weights are stateless, interchangeable cognitive compute; persistent identity, relational memory, planning, tool authority, verification, and audit remain user-owned outside those weights. The control plane therefore owns durable state, explicit capability scopes, and append-only evidence — never prompt text or conversational alignment.

## Six domains

| # | Domain | Durable state | Wire contract | Enforcement |
| :-- | :------ | :------------ | :------------ | :---------- |
| 1 | **Identity** | Operator cryptographic identity, `org_scope_id`, Runtime vs. Release Authority trust chains | `xcp_envelope.v1` | Separate trust chains; no single component may hold both Runtime and Release authority (`SEC-BOUND-0005`). |
| 2 | **Memory (Xrd Brain)** | `nodes`, `edges`, `instructions_registry`, `evidence_ledger`, `context_packets`, `audit_history` | `xrd_context_mask.v1` | Scope-limited projections; deterministic watchers only; provenance ranks gate promotion. |
| 3 | **Planning** | Stage 2 task decomposition and read-only invariants | `invariants.v1`, `capability_envelope.v1` | `plan_digest_sha256` anchoring; invariants must pass before generation. |
| 4 | **Tools & Capabilities** | SHA-256 pinned capability catalog and harness descriptors | `capability_catalog.v1`, `xrd_native_harness.v1` | Pinned digests, loopback-only transport, Tier 3 disabled by default. |
| 5 | **Verification** | Offline 4-gate result and honest status | `dsse_envelope.v3`, `reb_trajectory.v1` | Fail-closed circuit breaker; Stage 4 Human Merge Gate before promotion. |
| 6 | **Audit** | Append-only audit history and signed trajectories | `reb_trajectory.v1`, `gts.psi.assurance_*` | Offline Sigstore/SLSA verification; no silent mutation. |

## Specification reading order

1. `docs/architecture/psi-system-overview.md` — vendor-neutral system map and trust boundaries.
2. `docs/spec/PSI-CONTROL-PLANE-v1.md` — six domains, locked Xrd parameters, and the open local loop.
3. `docs/spec/PSI-RES-OPS-0001.md` — operational boundaries, deterministic promotion, and circuit behavior.
4. `docs/spec/COMPLIANCE-CROSSWALK.md` — requirement-to-artifact mapping and claim discipline.
5. `docs/adr/ADR-SEC-0000.md` — compartmentalized authority and `Capability != Authority`.
6. `docs/adr/ADR-IP-0001.md` — modular IP airlock and the Tier 1A purity rules.
7. `security/SECURITY_BOUNDARIES.md` — active trust-boundary topology and compromise containment.
8. `SECURITY.md`, `CONTRIBUTING.md`, and `CODE_OF_CONDUCT.md` — disclosure, contribution, and community norms.

## 21-schema catalog

All schemas are Draft 2020-12 JSON Schema documents. Both `schemas/` and `gts_psi/schemas/` carry byte-exact parity.

| # | Schema | Contract |
| :-- | :------ | :-------- |
| 1 | `capability_catalog.v1.schema.json` | Pinned tool/capability catalog |
| 2 | `capability_envelope.v1.schema.json` | Short-lived scoped execution grant |
| 3 | `capability_envelope.v3.schema.json` | Current capability envelope |
| 4 | `dsse_envelope.v3.schema.json` | DSSE signed payload envelope |
| 5 | `gts.psi.assurance_collector_registry.v1.schema.json` | Assurance collector registry |
| 6 | `gts.psi.assurance_evidence.v1.schema.json` | Assurance evidence record |
| 7 | `gts.psi.assurance_observation.v1.schema.json` | Assurance observation |
| 8 | `hikari.config_policy_entry.v1.schema.json` | Configuration policy entry |
| 9 | `hikari.creative_mcp.v1.schema.json` | Creative MCP descriptor |
| 10 | `hikari_handoff.v1.schema.json` | Stateless out-of-process handoff |
| 11 | `hikari.obsidian_automation_profile.v1.schema.json` | Obsidian automation profile |
| 12 | `hikari.plugin_manifest.v1.schema.json` | Plugin manifest |
| 13 | `invariants.v1.schema.json` | Read-only Stage 2 invariants |
| 14 | `psdl_policy.v1.schema.json` | PSDL rule document |
| 15 | `reb_trajectory.v1.schema.json` | Signed execution trajectory |
| 16 | `steward_learning_rule.v1.schema.json` | Staged StewardLearningRule |
| 17 | `steward_tick_receipt.v1.schema.json` | Steward tick receipt |
| 18 | `xcp_envelope.v1.schema.json` | Cross-protocol identity envelope |
| 19 | `xrd_adapter_capabilities.v1.schema.json` | Adapter capability manifest |
| 20 | `xrd_context_mask.v1.schema.json` | Scoped context projection |
| 21 | `xrd_native_harness.v1.schema.json` | Native harness descriptor |

## Offline quickstart

Prerequisites: Go (toolchain used by `go/`), Python 3.12+ with test dependencies (hash-pinned in `.github/requirements/ci-test.txt`), and the FSFE REUSE CLI (`reuse`). The validator's `--require-reuse-cli` flag fails closed when `reuse` is unavailable, so run the last command only in an environment that has it.

```bash
# Optional one-time venv bootstrap (hash-verified; requires network once if not pre-cached)
python3 -m venv /tmp/psi-venv && . /tmp/psi-venv/bin/activate
python3 -m pip install --no-cache-dir --require-hashes -r .github/requirements/ci-test.txt

# Go contracts and native harness (run from repository root; module in go/go.mod)
go -C go vet ./...
go -C go test -v ./...

# Python unit and adversarial negative tests (offline)
python3 -B -m pytest -p no:cacheprovider -q

# Security/IP profile and REUSE enforcement
python3 -B tools/validate_security_profile.py --repo-root . --require-reuse-cli
reuse lint
```

The four-gate circuit breaker is: **Gate A** syntax and Draft 2020-12 schemas, **Gate B** security/IP profile, **Gate C** unit and negative tests, and a conditional **Gate D**. A slice is recorded `preserved`, `failed`, or `unresolved` before the Stage 4 Human Merge Gate; retry exhaustion after three attempts stops the slice cleanly.

## Tier 1A vs. Tier 2 boundary

- **Tier 1A (this repository):** Apache-2.0 code, schemas, scripts, and validators; CC-BY-4.0 documentation, ADRs, and notices. 100% Tier 1A. Permissive in-process dependencies only; zero copyleft linking, vendoring, or submodules.
- **Tier 2 (not in this repository):** proprietary production offerings, vendor-specific adapters, and non-public models or runtimes. No Tier 2 source, binary, credential, or workstation-specific configuration is present here. Tier 3 tools remain out-of-process, stateless, disabled by default, and excluded from any GTS release bundle.

## Claim discipline (`strict_aligned_vs_conformant`)

| Wording | When it is allowed |
| :------ | :----------------- |
| `aligned with` / `mapped to` | Design intent or an artifact-to-requirement mapping where no automated check has run. |
| `conformant` / `mechanically verified` | An automated gate in this repository passed and the observation is reproducible. |
| `certified` | Only after an accredited external audit; never claimed by this repository. |

## UI preview

Four CC-BY-4.0 screenshots from the public Hikari UI, arranged 2x2. They illustrate workflow shape, not a product endorsement.

|  | **Workbench** | **Operations** |
| :-- | :------------- | :-------------- |
| **Chat** | ![chat-refractor-context](docs/screenshots/chat-refractor-context.png) | ![workbench-advisory](docs/screenshots/workbench-advisory.png) |
| **System** | ![operations-triage-spatial](docs/screenshots/operations-triage-spatial.png) | ![system-models-integrations](docs/screenshots/system-models-integrations.png) |

## Ecosystem blueprints

- [Hikari reference architecture](docs/ecosystem/hikari-reference-architecture.md) — screenshots, six-pillar summary, sanitized five-package tree, and zero Tier 2 code.
- [PSI skills architecture](docs/ecosystem/psi-skills-architecture.md) — foundry tree, 0555/0444 versus 0700/0600 posture, Playbooks/Skills/Principles split, and the deterministic validation triad.
- [PSI agent profiles](docs/ecosystem/psi-agent-profiles.md) — sanitized Agent-Profiles-Public tree and the 11-role `psi-*` responsibility/non-authority matrix.

## Repository layout

```
PSI-Architecture/
  .github/            SHA-pinned CI, CodeQL, Scorecard, and SLSA v1.2 release workflows
  go/                 Go contracts, exit codes, plan digest, policy gate, native harness
  gts_psi/            Python package, bundled schemas, strict JSON loader
  invariants/         Read-only invariant contracts
  schemas/            21 Draft 2020-12 schemas (mirrored byte-exactly in gts_psi/schemas/)
  security/           Security boundaries and machine profile
  tests/              Unit, negative, schema, and docs-contract tests
  tools/              Security-profile validator and DSSE epoch tooling
  docs/               CC-BY-4.0 documentation, ecosystem blueprints, screenshots
```

## Security and responsible disclosure

Report security issues through `SECURITY.md`. Do not open public issues for undisclosed vulnerabilities. The public tree is scanned for secrets, workstation paths, and frozen forensic holds before export; the exporter fails closed on any finding.

## License

Code, schemas, scripts, and validators: Apache-2.0 (`LICENSE`). Documentation, ADRs, specifications, and notices: CC-BY-4.0 (`LICENSE-DOCS`). See `REUSE.toml` for path-specific annotations and override precedence.
