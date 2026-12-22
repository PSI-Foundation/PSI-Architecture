# ADR-SEC-0000: GTS Master Security Boundaries & Composable Containment Profiles

- **Status:** ACCEPTED & ACTIVE (v1.0 — November 2026)
- **Organization:** Guild Technology Solutions (GTS)
- **Rule Identifiers:** `SEC-BOUND-0001` through `SEC-BOUND-0010`
- **Machine Schema Target:** `security/security_profile.yaml` (`gts.security.boundaries/v1.1`)
- **Companion Standards:** `ADR-IP-0001`, `PSI-RES-OPS-0001`, `COMPLIANCE-CROSSWALK.md`

## 1. Portfolio Compromise Containment Invariant

No single GTS control service, operator credential, AI agent harness, IPC/network relay, build pipeline, or individual deployment shall possess sufficient authority to cause an uncontained breach across trust boundaries (`Capability != Authority`; `Compromise of Control Plane != Compromise of Endpoint`). Execution authority is compartmentalized by **trust domain, host/compartment, capability primitive, and time**, with the local Policy Decision Point (Slot 3) acting as final authoritative gatekeeper.

### 1.1 Generalized Four-Slot Architectural Boundary Model

1. **Slot 1 — Initiator / Orchestrator:** CLI user, Workbench UI, agent host, or fleet manager. Holds zero raw root access and zero master release keys.
2. **Slot 2 — Transport / IPC Relay:** Unix domain socket, stdio MCP channel, loopback HTTP bus, or blind connector. Treated strictly as an untrusted conduit.
3. **Slot 3 — Authoritative Local Policy Enforcer (PDP):** Loom / PSDL validator (`schemas/psdl_policy.v1.schema.json`) and repository gatekeepers (`tools/validate_security_profile.py`) enforcing default-deny, Forbid-Wins authorization.
4. **Slot 4 — Scoped Capability Executor (PEP):** Executes only schema-validated, SHA-256 pinned primitives inside Linux Landlock LSM (ABI v6+), `seccomp-bpf`, `unshare -rn`, or KVM compartments.

## 2. Composable Security Profiles & Dispositions

Every GTS repository declares active profiles in `security/security_profile.yaml` while explicitly accounting for all ten rules (`ENFORCED`, `ADAPTED` with mechanism + rationale, or `NOT_APPLICABLE` with architectural rationale for inactive profiles):

| Profile ID | Mandatory Rule Coverage | Target Software Classes |
| :--- | :--- | :--- |
| **`A_CORE_CONTAINMENT`** | Invariant + `SEC-BOUND-0001`, `0002`, `0009` (Local), `0010` | 100% of GTS repositories (schemas, CLIs, UIs, orchestrators, OS packages) |
| **`B_EPHEMERAL_PROVENANCE`** | `SEC-BOUND-0004`, `0005` (Release vs. Runtime Trust) | Agent orchestrators, MCP/skill hosts, research pipelines, distributed artifacts |
| **`C_STAGED_OPERATIONS`** | `SEC-BOUND-0006`, `0007`, `0009` (Remote Cut-Off) | OS platforms (`Guild-Linux`), signed `binhost` pipelines, staged updaters |
| **`D_MULTITENANT_FLEET`** | `SEC-BOUND-0003`, `0005` (Entitlement CA), `0008` | Deferred Stage 3 multi-tenant fleet platforms (`Hikari Enterprise`) |

## 3. Canonical Catalog of Containment Rules (`SEC-BOUND-0001`..`0010`)

- **`SEC-BOUND-0001` — Zero Universal Shell or Unrestricted Execution [Profile A]:** Wildcard shell execution (`shell=True` or unrestricted command strings) is prohibited. Subprocesses execute via structured argument arrays (`shell=False`), and agent/MCP tools bind to canonical tuples `(harness_id, server_id, capability_uri, sha256_digest)`.
- **`SEC-BOUND-0002` — Local Policy Engine as Authoritative Enforcer [Profile A]:** Local PSDL evaluation (`default_effect: "DENY"`, strict `FORBID > REQUIRE_APPROVAL > ALLOW > DENY`) governs every action and emits canonical verdicts: `ALLOW`, `LOCAL_POLICY_DENIED`, `CONTEXT_OR_TENANT_MISMATCH`, or `APPROVAL_REQUIRED`.
- **`SEC-BOUND-0003` — Isolated Cryptographic Trust Contexts [Profile D / Adapted C]:** Distinct tenants or OS compartments maintain isolated cryptographic keys and trust contexts (`ADAPTED` via KVM/namespace isolation on single-tenant `Guild-Linux`; `NOT_APPLICABLE` on pure offline specifications).
- **`SEC-BOUND-0004` — Short-Lived Ephemeral Capability Envelopes [Profile B]:** Execution steps bind to expiring (`<=30 min` local default) `capability_envelope.v1` tokens locking `plan_digest_sha256`, `pre_state_git_sha`, `invariants_sha256`, `mask_id`, `DENY_ALL`/`ALLOWLIST_ONLY` egress, and `realpath`-normalized `allowed_write_roots`.
- **`SEC-BOUND-0005` — Independent Cryptographic Trust Chains [Profile B + D]:** Runtime execution credentials are strictly separated from offline Release Authority keys used to sign SLSA v1.2 provenance, `.sigstore.json` bundles, and Portage `binpkg-signing` artifacts (and separated from Profile D Entitlement CAs).
- **`SEC-BOUND-0006` — Ring-Based Deployment & Rollout Isolation [Profile C]:** Global instant-push primitives are prohibited; OS and binary updates progress sequentially across `gts-internal -> staging -> canary -> stable` rings with automated soak gates.
- **`SEC-BOUND-0007` — Multi-Party Authorization & High-Risk Ceremony [Profile C]:** High-blast-radius changes require dual control, or—under the approved **Solo-Founder Two-Ceremony Adaptation**—an isolated automated Gate A–C verification pass paired with an explicit Stage 4 Human Merge Gate / hardware FIDO2 signing ceremony and immutable audit receipt.
- **`SEC-BOUND-0008` — Strict Hub-and-Spoke Isolation [Profile D]:** Multi-tenant relay infrastructure operates as a blind per-tenant transport spoke with zero cross-tenant routing or shared queue memory.
- **`SEC-BOUND-0009` — Independent Emergency Cut-Off Switches [Profile A Local / Profile C Remote]:** Local runtimes enforce bounded circuit-breaker retry caps (`1..5`, default `3`) and deterministic cooperative cancellation preserving clean working trees.
- **`SEC-BOUND-0010` — Component Blast Radius Matrix [Profile A]:** `security/SECURITY_BOUNDARIES.md` must commit under the same revision as `security/security_profile.yaml` and maintain `## 4. Blast Radius Matrix` with at least 3 concrete component rows.

## 4. Frozen Forensic Hold Exemption

Frozen forensic and historical recovery directories (`F02`, `F05`, `F07`, `F08`, `native`, `Hikari-Hermes-Pilot`) are strictly read-only and excluded from retroactive template injection or automated indexing via `EXCLUDED_FORENSIC_PATHS`.
