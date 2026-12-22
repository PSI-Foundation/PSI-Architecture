# Wave 2 Build Guide: Xrd Brain & Zero-Cold-Load Continuity (`Hikari v0.3.0`)

- **Prerequisite Baseline:** Wave 1 Tier 1A contracts promoted in `gts-psi` (`schemas/*.v1.schema.json` + `tools/validate_security_profile.py`).
- **Deferred Scope Guard:** Keep Stage 3 (`Hikari Enterprise` Profiles C+D and `Guild Economy` federation) strictly out of Wave 2 slices.

## 1. Reconciled Workstation Topology & Containment Rules

- **Loopback Service Map (`127.0.0.1` Only — Zero `0.0.0.0` Listeners):**
  - Hikari API: `127.0.0.1:8000`
  - PostgreSQL 16+: `127.0.0.1:5432`
  - Redis (`maxmemory 512mb`, `volatile-lru`, `TTL = 604800s`): `127.0.0.1:6379`
  - Qdrant Vector DB (cold-discovery fallback only, `<10%` turns): `127.0.0.1:6333`
  - Workstation Local Ollama (reconciled live port): `127.0.0.1:11435` (`OLLAMA_MODELS=/home/operator/.local/share/hikari/models/llm`)
  - Kokoro Voice Service: `127.0.0.1:8880` (`sha256:0d6aaf5af16ad18371c01c396efc9d2e79726958857a6db090332e62e0219a21`)
- **Storage & Hold Discipline:** Place all database volumes, worktrees, and test caches on `/var/lib/gts-ai`. Leave root NVMe hot models (`90G` `llm`, `13G` `speech`, `610M` `embeddings`), frozen forensic holds (`F02`, `F05`, `F07`, `F08`, `native`, `Hikari-Hermes-Pilot`), and `CODEX-UNREBASED-HOLD` worktrees untouched.

## 2. Atomic Execution Slices (Phases 1–4)

### Phase 1 — PostgreSQL 16+ Relational Core & AST `H2`/`H3` Obsidian Indexer
1. Provision schema DDL (`pgcrypto`, `nodes`, `edges`, `instructions_registry`, `evidence_ledger`, `context_packets`, `audit_history`) enforcing:
   - Partial unique index `UNIQUE (org_scope_id, uri_path) WHERE (superseded_by IS NULL)` on `nodes`.
   - Hard constraint `chk_no_llm_verified_promotion` on `evidence_ledger` blocking `writer_kind = 'LLM_SCRIBE'` from inserting `source_rank = 'VERIFIED_LIVE_STATE'` or `status = 'ACCEPTED'`.
2. Build the debounced (`250 ms`) vault watcher using `markdown-it-py` or `tree-sitter-markdown` (never regex) splitting notes at `H2`/`H3` boundaries (`#__root__` preamble), normalizing CRLF -> LF, computing SHA-256 `mtime_hash`, extracting `[[wikilink]]` (`weight = 1.0`) and YAML frontmatter (`blocks`, `governed_by`, `validates`, `weight = 2.0`) edges, and skipping `.git/`, `.obsidian/`, and `EXCLUDED_FORENSIC_PATHS`.
3. **Exit Gate:** SQL negative test proves `LLM_SCRIBE` `VERIFIED_LIVE_STATE` insert raises check violation; AST watcher hashes match deterministic section fixtures.

### Phase 2 — Event-Driven Reconciler & Redis Capsule Compiler
1. Subscribe to Redis Stream `hikari:events` and enforce write-time supersession (`rank_new >= rank_old` from `DETERMINISTIC_WATCHER` only; lower-rank conflicts mark `CONFLICTED` and alert Risk Register).
2. Pack Tier 2 capsules via greedy knapsack (`Score(n) = w_edge * decay(dt) * domain_match(n)`) within `xrd_context_mask.v1` `tier2_max` (`2,500–4,000` tokens, `4,096` hard ceiling), compute `manifest_hash = SHA256(git_head || rules_hash || nodes_hash || evidence_hash)`, write `capsule:{operation_id}` + `manifest:{operation_id}` to Redis (`TTL = 604800s`), and upsert PostgreSQL `context_packets`.
3. **Exit Gate:** Compiled capsules respect `<= 4,000` tokens, produce deterministic `manifest_hash`, and re-hydrate from `context_packets` in `<25 ms` on simulated Redis eviction.

### Phase 3 — Sub-10 ms Resume Drift Engine & 4-Segment Prefix Assembler
1. Implement single-`MGET` + direct `.git/HEAD` + indexed PostgreSQL pointer check classifying `ZERO_DRIFT` (`<5 ms`), `LOCALIZED_DRIFT` (slot patch), and `SEMANTIC_CONTRADICTION` (halt to Gate Queue + Risk Register).
2. Assemble prompts in strict static-to-volatile Segments 1–4 for prefix-cached execution (`vLLM --enable-prefix-caching`, `SGLang`, or `127.0.0.1:11435` Ollama).
3. **Exit Gate:** Benchmark confirms `<10 ms` `ZERO_DRIFT` resume and deterministic halt on injected `CONFLICTED` ledger row.

### Phase 4 — Context Inspector Telemetry & Qdrant `:6333` Cold-Discovery Fallback
1. Expose `/v1/context/kpis`, `/v1/context/capsule/{operation_id}`, `/v1/context/nodes`, and `WS /v1/context/sql-trace` on Hikari API `127.0.0.1:8000`.
2. Gate Qdrant `127.0.0.1:6333` strictly behind Tier 1 SQL triage returning `<3` nodes for a net-new `intent_key`, promoting verified hits to `promoted_discovery` edges (`weight = 1.2`).
3. **Exit Gate:** Warm operations bypass `:6333` (`>90%` pure SQL+Redis turns); cold-discovery hits persist as SQL edges on subsequent turns.
