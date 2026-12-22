# PSI-RES-OPS-0001: Research Operations, Epistemic Firewall & Honest-Failure Charter

- **Status:** CANONICAL CHARTER (v1.0 — November 2026)
- **Organization:** Guild Technology Solutions (GTS)
- **Governed Schemas:** `invariants.v1.schema.json`, `reb_trajectory.v1.schema.json`
- **Companion Specifications:** `ADR-SEC-0000`, `ADR-IP-0001`, `PSI-CONTROL-PLANE-v1.md`, `COMPLIANCE-CROSSWALK.md`

## 1. Epistemic Grounding Protocol (`istl-read-intelligence-001`)

Every research artifact, architectural review, and Stage 4 Research Evidence Bundle (`reb_trajectory.v1`) enforces strict claim separation:

- **`[VERIFIED]`:** Directly backed by deterministic watcher output (git commit SHA, CLI exit code, cryptographic file digest, or passing sandbox test). Mechanically blocked in `reb_trajectory.v1` and PostgreSQL `evidence_ledger` (`chk_no_llm_verified_promotion`) unless `verified_by_deterministic_watcher == true`.
- **`[INFERENCE]`:** Engineering synthesis or model-generated hypothesis not yet verified by a deterministic watcher. Barred from automatic promotion into `ACCEPTED` ground truth.
- **`[UNKNOWN]`:** Explicitly logged missing input, unverified path, or absent tool binary. Halts speculative scope expansion instead of fabricating guesses.

## 2. Closed-Loop Four-Stage Engineering Lifecycle

1. **Stage 1 — Research & Epistemic Grounding:** Execute zero-privilege pre-retrieval slot audits, `ADOPT -> PROFILE -> EXTEND -> BUILD` evaluation, Design Structure Matrix (DSM) coupling analysis, and STAMP/STPA unsafe-control-action hazard passes, sealing a Frozen Research Pack.
2. **Stage 2 — Constrained Architecture & Read-Only Invariants:** Author threat-model-constrained ADRs, write `INVARIANTS.json` (`invariants.v1`) and adversarial negative tests *before* implementation, lock `immutable_test_files` with SHA-256 digests, and issue a plan-hashed `capability_envelope.v1`.
3. **Stage 3 — Time-of-Generation 4-Gate Circuit Breaker:** Apply atomic diffs inside an offline (`DENY_ALL` / `unshare -rn`) copy-on-write workspace with `INVARIANTS.json` and `immutable_test_files` mounted read-only (`MS_RDONLY`):
   - **Gate A:** Compiler, static types, and JSON Schema Draft 2020-12 validation.
   - **Gate B:** Static security analysis, secret scan, MCP SHA-256 digest pin check, and Loom PSDL evaluation.
   - **Gate C:** Offline unit tests plus adversarial negative tests, followed by post-run SHA-256 re-verification of `immutable_test_files`.
   - **Gate D (Conditional):** Formal or property-based verification (`tla+`, `kani`, `lean4`, `hypothesis`) on security-critical authority or cryptographic modules.
   If checks fail after `N` bounded retries (`N in [1..5]`, default `3`), the circuit breaker trips cleanly, destroys the ephemeral sandbox without touching canonical working trees, and records an honest `preserved`, `failed`, or `unresolved` outcome.
4. **Stage 4 — Attested Promotion & Evidence:** Passing slices require an explicit **Human Merge Gate**, independent Release Authority SLSA v1.2 provenance, and an offline Sigstore verification bundle (`.sigstore.json`) recorded in `reb_trajectory.v1` (`SEC-BOUND-0005`, `SEC-BOUND-0007`).

## 3. Sovereign Non-RLHF Training Governance (Wave 5 RLVR)

GTS rejects human-flattery RLHF preference polling. Wave 5 post-training uses **Reinforcement Learning from Verifiable Rewards (RLVR)** with GRPO/DAPO exclusively after `500–2,000` real `reb_trajectory.v1` bundles accumulate and pass four hard filters: `executor.training_eligible == true`, valid offline `.sigstore.json`, `verified_by_deterministic_watcher == true`, and `(manifest_hash, plan_digest_sha256)` deduplication.

Rollouts optimize the deterministic composite reward:
`R(tau) = 0.45 * R_gates(tau) + 0.30 * R_boundary(tau) + 0.25 * R_epistemic(tau) - 0.05 * retries(tau)`
rewarding Gate A–D progression, zero boundary violations, and honest `[UNKNOWN]` / verified-state epistemic calibration while applying terminal `-1.0` penalties to policy violations or sycophantic agreement with false premises.

## 4. Mandatory Compliance Claim Hygiene

Never overclaim external audit status. Restrict documentation to `aligned with` / `mapped to` for unaudited standards, `mechanically verified` / `conformant` where deterministic automated checks pass, `built on` / `implements` for direct wire/kernel protocols, and reserve `certified` strictly for active certificates issued by accredited third-party conformity assessment bodies.
