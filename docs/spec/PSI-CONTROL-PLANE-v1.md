# PSI-CONTROL-PLANE-v1: Six-Domain Control Plane & Xrd Continuity Specification

- **Status:** CANONICAL SPECIFICATION (v1.0 — November 2026)
- **Organization:** Guild Technology Solutions (GTS)
- **Wire Contracts:** `xrd_context_mask.v1`, `capability_envelope.v1`, `psdl_policy.v1`, `capability_catalog.v1`, `hikari_handoff.v1`, `reb_trajectory.v1`
- **Governing ADRs:** `ADR-SEC-0000`, `ADR-IP-0001`, `PSI-RES-OPS-0001`

## 1. Core Thesis & Six Isolated Governance Domains

**"A model is not a PSI."** Neural weights are stateless, interchangeable cognitive compute. Personal Systems Intelligence (PSI) maintains user sovereignty by isolating six persistent domains outside model weights:

1. **Identity:** Operator cryptographic identity, `org_scope_id` isolation (`local` default), and separate Runtime vs. Release Authority trust chains (`SEC-BOUND-0005`).
2. **Memory (Xrd Brain):** Normalized relational index (`nodes`, `edges`, `instructions_registry`, `evidence_ledger`, `context_packets`, `audit_history`) and scoped `xrd_context_mask.v1` projections.
3. **Planning:** Deterministic Stage 2 task decomposition anchored to `plan_digest_sha256` and read-only `invariants.v1` contracts prior to code generation.
4. **Tools & Capabilities:** SHA-256 pinned capability registry (`capability_catalog.v1`) separating cognitive Brains (`Ollama`, `vLLM`) from execution Harnesses (`Hikari-Runtime`, `Hermes`, `Kokoro`, quarantined Tier 3 workers).
5. **Verification:** Offline Time-of-Generation 4-Gate Circuit Breaker (Gates A–D) enforcing fail-closed validation before any working tree promotion.
6. **Audit:** Append-only `audit_history` and signed `reb_trajectory.v1` bundles with SLSA v1.2 and Sigstore offline verification.

### 1.1 Open Local Loop Guarantee (Profiles A + B)

The baseline single-node loop—`xrd_context_mask.v1` -> local Brain (`Ollama` / `vLLM`) -> Loom PSDL + offline 4-Gate sandbox -> `reb_trajectory.v1`—remains runnable using **Tier 1A and Tier 1B** components without requiring proprietary Tier 2 dependencies.

## 2. Locked Wave 0 Xrd Brain Engineering Parameters

All Xrd implementations across `gts-psi` and `Hikari v0.3.0` bind to the following five locked design parameters:

| Parameter | Locked Canonical Specification | Enforcement & Override Mechanics |
| :--- | :--- | :--- |
| **1. Token Budgets** | **Tier 0 Skeleton:** `<= 400` tokens; **Tier 1 SQL Triage:** `<= 600` tokens; **Tier 2 Hydrated Capsule:** `2,500–4,000` tokens (`4,096` hard ceiling) | Enforced in `schemas/xrd_context_mask.v1.schema.json`; `8,000`-token ceiling permitted exclusively when `gate_d_override: true` (`instructions_registry.max_capsule_tokens`). |
| **2. Obsidian Granularity** | **`H2` / `H3` Heading Block Level** (`file_uri#heading-slug`; preamble before first `H2` indexed as `file_uri#__root__` inheriting YAML frontmatter) | Parsed deterministically via AST (`markdown-it-py` or `tree-sitter-markdown`, never regex) with CRLF-normalized SHA-256 `mtime_hash`. |
| **3. Source Hierarchy & Supersession** | `VERIFIED_LIVE_STATE (1.00) > CANONICAL_GITHUB_STATE (0.85) > USER_PROVIDED (0.70) > INFERENCE (0.40)` | Auto-supersession (`superseded_by`) requires `rank_new >= rank_old` AND `writer_kind = 'DETERMINISTIC_WATCHER'`; lower-rank or `VERIFIED_LIVE_STATE` conflicts halt and emit `SEMANTIC_CONTRADICTION`. |
| **4. Redis Capsule Cache & Fallback** | Redis `:6379` `maxmemory 512mb`, `maxmemory-policy volatile-lru`, `TTL = 604,800s` (`7` days) | Holds ~32,000 `16 KB` capsules in RAM; cache misses hydrate transparently from PostgreSQL `:5432` `context_packets` in `<25 ms`. |
| **5. Context Inspector Scope** | **Priority 1:** Top KPI Strip + Capsule Manifest Hash & Drift Status + Relational Datatable Explorer; **Priority 2:** Tri-Brain Router + Token Timeline + Atomic SQL/Cache Log | Served via Hikari API `:8000` (`/v1/context/kpis`, `/v1/context/capsule/{operation_id}`, `/v1/context/nodes`, `WS /v1/context/sql-trace`). |

## 3. Sub-10 ms Resume Drift Engine, 4-Segment Prefix & Vector Fallback

1. **Millisecond Resume Check:** On operation resume, Xrd executes a single Redis `MGET` (`manifest:{operation_id}`, `capsule:{operation_id}`), compares direct `.git/HEAD` ref state and indexed PostgreSQL `mtime_hash` / `CONFLICTED` counts, and routes deterministically:
   - **`ZERO_DRIFT`:** All pointers match -> dispatch cached capsule immediately (`<5 ms`).
   - **`LOCALIZED_DRIFT`:** `1–3` non-conflicting blocks mutated -> patch only mutated slots, recompute `manifest_hash = SHA256(git_head || rules_hash || nodes_hash || evidence_hash)`, refresh Redis, and dispatch.
   - **`SEMANTIC_CONTRADICTION`:** Active `CONFLICTED` evidence row or unauthorized diff -> halt execution and escalate to Gate Queue + Risk Register.
2. **Static-to-Volatile 4-Segment Prompt Framing:** Prompts assemble strictly as `[Segment 1: Core Authority & Gate Policy]` -> `[Segment 2: Matched Domain Rules (ORDER BY rule_id)]` -> `[Segment 3: Reconciled State Capsule & H2/H3 Slices]` -> `[Segment 4: Volatile Live Prompt / Error Trace]`, maximizing prefix-cache reuse on `vLLM`, `SGLang`, `Ollama`, and cloud APIs with zero idle VRAM retention across paused tasks.
3. **Cold-Discovery Vector Scoping (`:6333`):** Over `90%` of turns execute purely on PostgreSQL + Redis. Qdrant `:6333` is queried only when Tier 1 SQL triage returns `<3` nodes for a net-new `intent_key`, promoting validated hits into `promoted_discovery` relational edges (`weight = 1.2`).
