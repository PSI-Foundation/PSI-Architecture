# GTS Repository Constitution (`gts-psi`)

## 1. Core Architectural Invariants
- **Model Independence ("A model is not a PSI"):** Language models are stateless, replaceable cognitive compute. Persistent identity, relational memory (Xrd Brain), planning, tool authority, verification, and audit remain user-owned outside model weights. Never treat prompt text or conversational alignment as a security boundary.
- **Externalized Authority (`Capability != Authority`, `ADR-SEC-0000`):** Every privileged action requires authorization from the external Local Policy Enforcer (Loom / PSDL, Slot 3) bound to a short-lived `capability_envelope.v1` and SHA-256 pinned `(harness_id, server_id, capability_uri, sha256_digest)` tuples (`SEC-BOUND-0001`, `SEC-BOUND-0002`, `SEC-BOUND-0004`). Invoke subprocesses exclusively via structured argument arrays without shell interpolation.
- **Deterministic Watchers Only (`PSI-RES-OPS-0001`):** Language models must never promote claims directly to `VERIFIED_LIVE_STATE` or update `superseded_by` pointers in PostgreSQL or the Evidence Ledger. Only deterministic watchers (git plumbing, test runners, AST parsers, cryptographic hashers) may promote verified ground truth. Tag material claims with `[VERIFIED]`, `[INFERENCE]`, or `[UNKNOWN]` under the rank order `VERIFIED_LIVE_STATE (1.00) > CANONICAL_GITHUB_STATE (0.85) > USER_PROVIDED (0.70) > INFERENCE (0.40)`.

## 2. Modular IP Airlock (`ADR-IP-0001`)
- `gts-psi` is strictly **100% Tier 1A** (`Apache-2.0` for schemas, scripts, security profiles, and validators; `CC-BY-4.0` for ADRs, specifications, and notices) under 100% Guild Technology Solutions copyright title with inbound GTS CLA governance (`CONTRIBUTING.md`) and brand reservation (`NOTICE`).
- Enforce **Rule IP-01** (permissive SPDX in-process allowlist only), **Rule IP-02** (zero copyleft linking, vendoring, or submodules), **Rule IP-03** (out-of-process stateless `hikari_handoff.v1` execution for Tier 3 tools), **Rule IP-04** (`bundled_in_gts_release: false` and `default_enabled: false` for Tier 3), and `training_eligible: false` whenever upstream terms restrict derivative training.

## 3. Storage, Secret & Forensic Hygiene
- Place all temporary git worktrees, virtual environments, caches, and agent profiles under a dedicated workspace root rather than `/`. Keep hot local model directories on root NVMe untouched unless explicitly instructed by the operator.
- **Frozen Forensic Holds (`EXCLUDED_FORENSIC_PATHS`):** Never mount, edit, lint, index, or inject templates into `F02`, `F05`, `F07`, `F08`, `native`, or `Hikari-Hermes-Pilot`. Treat historical `CODEX-UNREBASED-HOLD` checkouts as strictly read-only.
- Never inspect, print, or stage secret files, environment credential files, SSH/GPG keys, or recovery keys. Keep agent memory and skill modifications gated behind explicit manual operator approval.

## 4. Verification, Circuit Breaker & Execution Discipline
- **Turn-1 Read-Only Orientation:** Perform zero file writes on Turn 1; verify repository state, active profile boundaries, and `[UNKNOWN]` blockers first, then pause for operator confirmation.
- **4-Gate Circuit Breaker:** Validate every slice offline (`DENY_ALL` / `unshare -rn`) with read-only invariants and negative tests across Gate A (syntax/Draft 2020-12 schemas), Gate B (`python3 -B tools/validate_security_profile.py`), Gate C (`python3 -B -m unittest discover -s tests -v`), and conditional Gate D. Trip cleanly after 3 failed retries and record honest `preserved`, `failed`, or `unresolved` status before the Stage 4 Human Merge Gate.
- **Compliance Claim Guardrail:** Use `aligned with` / `mapped to` for unaudited frameworks, `conformant` / `mechanically verified` only where automated checks pass, and never claim `certified` without an accredited external audit.
- **Next Wave Reference:** Read `docs/architecture/psi-system-overview.md` on demand when planning Wave 2 Xrd Brain implementation.

## Shift-Left Protocol (Governed)
- On operator `shift left`, finish the active task, then emit one `[INFERENCE]` `SHIFT_LEFT_PROPOSAL` targeting the highest-determinism tier: `T4` policy/tool gate > `T3` negative test/schema > `T2` staged `StewardLearningRule` > `T1` skill/prose (net-neutral budget).
- Never use prose-only fixes for bugs, redaction, or authority violations; never self-edit locked skills, configs, or canonical repos (`SEC-BOUND-0007`).