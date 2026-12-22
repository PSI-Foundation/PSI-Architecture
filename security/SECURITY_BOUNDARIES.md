# Security Boundaries & Compromise Containment: Personal Systems Intelligence (`gts-psi`)

- **Project ID:** `gts-psi`
- **Master Specification:** `ADR-SEC-0000`
- **IP Governance Standard:** `ADR-IP-0001` (`TIER_1A_OPEN_CONTRACT`)
- **Machine Profile:** `security/security_profile.yaml` (`gts.security.boundaries/v1.1`)
- **Active Profiles:** `A_CORE_CONTAINMENT`, `B_EPHEMERAL_PROVENANCE`

## 1. Local Compromise Containment Invariant

Compromise or hallucination of any external AI model, agent harness, or untrusted pull-request payload interacting with `gts-psi` MUST NOT grant arbitrary shell execution, weaken read-only `INVARIANTS.json` or security-profile validation rules, touch frozen forensic holds (`F02`, `F05`, `F07`, `F08`, `native`, `Hikari-Hermes-Pilot`), or forge Release Authority provenance signatures. All execution authority remains externalized behind declarative `psdl_policy.v1` rules, short-lived plan-hashed `capability_envelope.v1` scopes, and Stage 4 Human Merge Gates (`Capability != Authority`).

## 2. Active Trust Boundary Topology

- **[Slot 1] Caller / Initiator:** Local operator CLI, CI runner, or isolated agent harness operating inside a dedicated `/storage` Git worktree.
- **[Slot 2] Transport / Conduit:** Local filesystem files and schema-validated JSON/YAML wire artifacts (`schemas/*.v1.schema.json`), treated as untrusted inputs until validated.
- **[Slot 3] Authoritative Local Policy Enforcer:** `tools/validate_security_profile.py` (fail-closed Draft 2020-12 schema, 10-rule `ADR-SEC-0000` disposition, `ADR-IP-0001` license airlock, and forensic-hold gatekeeper) paired downstream with Loom (`psdl_policy.v1` -> Apache-2.0 Cedar + Linux Landlock LSM / `seccomp-bpf`).
- **[Slot 4] Scoped Executor:** Argument-array (`shell=False`) Python verification scripts and read-only POSIX repository auditors (`scripts/audit-repos-readonly.sh`) running with `DENY_ALL` network egress.

## 3. Rule Adaptations & License Quarantine Boundaries

- **`SEC-BOUND-0004` (Local Plan-Hashed Adaptation):** Single-node local engineering slices bind authority to `plan_digest_sha256`, `pre_state_git_sha`, `invariants_sha256`, `<=30 min` TTLs, and `realpath`-resolved `allowed_write_roots` rather than cloud KMS tokens.
- **`SEC-BOUND-0007` (Solo-Founder Two-Ceremony Adaptation):** Mainline promotion requires both an isolated offline Gate A–C verification pass and an explicit Stage 4 Human Merge Gate + Release Authority signing ceremony.
- **Tier 3 Copyleft & EULA Airlock (`ADR-IP-0001` Rules `IP-01`–`IP-04`):** `gts-psi` contains 100% Tier 1A artifacts (`Apache-2.0` and `CC-BY-4.0`) with zero Tier 2 or Tier 3 imports. Quarantined Tier 3 tools (`ComfyUI-MosaicRestore` under `AGPL-3.0-only`, `DeepMosaics` under `GPL-3.0-or-later`, and custom-EULA models) are strictly isolated out-of-process behind stateless `hikari_handoff.v1` envelopes with `bundled_in_gts_release: false`, `default_enabled: false`, and `training_eligible: false`.

- **`SPEC-RB-03` / `SPEC-RB-04` / `SPEC-RB-06` (Wave 8C Room-B Hardening):** Signed `capability_catalog.v1` tuples may bind static human-authored `external_consequence` summaries (`1..180` UTF-8 chars) with `allow_llm_override: false` alongside deterministic `SEC-BOUND-0010` blast-yield tiers (`gts_psi/blast_badge.py`, failing closed on unmapped tuples or Slot 1/MCP cover-text overrides); `gts_psi/strict_json.py` rejects duplicate JSON keys, Trojan Source BiDi codepoints (`U+202A..U+202E`, `U+2066..U+2069`), nesting depth `> 32`, and payloads `> 1 MiB` prior to Draft 2020-12 schema validation; and `gts_psi/envelope_clock.py` tracks monotonic active subprocess execution while logging `SUSPEND_GAP_UNCHARGED` events and unconditionally enforcing `not_after_utc` (`<= 1800s` subagent TTL ceiling) across host suspends.

## 4. Blast Radius Matrix (SEC-BOUND-0010)

| Compromised Component | Worst-Case Impact | Mitigating Boundary |
| :--- | :--- | :--- |
| `schemas/*.v1.schema.json` (Malformed or permissive schema edit) | Downstream payload typo or unexpected field acceptance if merged unchecked | `"additionalProperties": false` mandate, Draft 2020-12 meta-validation, negative fixture tests in Gate C, and Stage 4 Human Merge Gate |
| `tools/validate_security_profile.py` (Validator tamper attempt) | Weakened CI check inside an untrusted branch or ephemeral sandbox | Validator and `immutable_test_files` mounted `MS_RDONLY` with pre/post SHA-256 verification during Stage 3 4-Gate execution (`invariants.v1`) |
| `scripts/audit-repos-readonly.sh` (Audit script modification) | False-clean status report or unintended workspace traversal | Read-only git plumbing commands only, `EXCLUDED_FORENSIC_PATHS` guard, and independent commit SHA verification (`SEC-BOUND-0005`) |
| `overlay/` (Portage overlay metadata / future ebuild definitions) | Malformed overlay layout or unapproved package dependency metadata | Thin-manifest Portage layout (`masters = gentoo`), `REUSE.toml` Apache-2.0 check, and downstream `Guild-Linux` GPG `binpkg-signing` |
| Untrusted Agent Harness / External PR Input (Slot 1 Caller) | Attempted scope creep outside `gts-psi`, copyleft injection, or secret exposure | Isolated `/storage` worktree `allowed_write_roots`, `DENY_ALL` offline test namespace, `IP-01`/`IP-02` manifest scanner, and GTS CLA gate |
