<!--
SPDX-FileCopyrightText: 2026 Guild Technology Solutions
SPDX-License-Identifier: CC-BY-4.0
-->

# Skills Foundry Architecture (PSI Blueprint)

**Status:** Blueprint for readers and integrators. This document is descriptive and contains **zero Tier 2 source code**. It is a CC-BY-4.0 architecture note, not a runtime or deployment guide.

The skills foundry is a versioned pack of read-only procedures. It separates **Playbooks** (multi-step operational sequences), **Skills** (single-procedure `SKILL.md` artifacts), and **Principles** (non-negotiable invariants). The pack manifest is `psi.skill_pack.v1.json` at the foundry root; the source tree contains 20 skills and 2 contracts.

## 1. Sanitized foundry tree

```
psi.skill_pack.v1.json          # pack manifest: 20 skills, 2 contracts
skills/
├── codebase-inspection/SKILL.md
├── github/SKILL.md
├── gts-deepen-task/SKILL.md
├── gts-env-egress-guard/SKILL.md
├── gts-log-compactor/SKILL.md
├── gts-psi-guide/SKILL.md
├── gts-relay-dispatch/SKILL.md
├── gts-research-airlock/SKILL.md
├── gts-sdk-scaffold/SKILL.md
├── gts-session-checkpoint/SKILL.md
├── gts-skill-audit/SKILL.md
├── gts-skill-clone/SKILL.md
├── gts-skill-create/SKILL.md
├── gts-skill-index/SKILL.md
├── gts-ui-audit/SKILL.md
├── gts-ui-surface/SKILL.md
├── hermes-agent/SKILL.md
├── hikari-studio-author/SKILL.md
├── requesting-code-review/SKILL.md
└── simplify-code/SKILL.md
references/                      # optional supporting references
tooling/
├── audit_skill_pack.py
└── validation/
    ├── validate_contracts.py
    └── validate_skills.py
scripts/
└── psi_foundry_gate.py
```

Directories and files are illustrative at the top level. Caches, virtual environments, and local machine paths are omitted. Every published skill directory is `0555`, every `SKILL.md` is `0444`, and the manifest is `0444`; authoring and staging copies use the writable modes described below.

## 2. Playbooks / Skills / Principles split

| Content plane | Shape | Authority | Example |
| :--- | :--- | :--- | :--- |
| **Playbooks** | Multi-step operational sequences with a `playbook_id` and staged artifacts. | Consumed by capsules and operators; read-only to the foundry. | `GTS-HIKARI-PLAYBOOK-0001` in a resume capsule. |
| **Skills** | One procedure per `SKILL.md`, with the required seven sections and one manifest entry. | Executable only through the harness gate; never from a search result. | `gts-psi-guide`, `gts-skill-audit`. |
| **Principles** | Non-negotiable invariants that constrain both Playbooks and Skills. | Never waived by automation or model invocation. | `SEC-BOUND-0005`, `SEC-BOUND-0007`, `SEC-BOUND-0009`, `ADR-IP-0001`, `training_unlocked: false`, `stage_3_federation_enabled: false`. |

A Skill may consume a Playbook and may emit a walkthrough or recommendation artifact, but it may not mutate the worktree or bypass a human gate. The manifest records `mutates_worktree` and `requires_human_gate` per entry so that consumers can fail closed before execution.

## 3. Three-tier mode posture

| Tier | Use | Directory | File | Manifest |
| :--- | :--- | :--- | :--- | :--- |
| **Published read-only pack** | Distribution, audit, cloning | `0555` | `0444` (`SKILL.md`) | `0444` |
| **Authoring / staging** | Local drafting, test packs, atomic rewrite | `0755` | `0644` | `0644` |
| **Credential / secret slots** | Runtime secrets only; never skill payload | `0700` | `0600` | n/a |

The writable authoring tier is never the distribution tier. A new skill is created writable, validated, and then locked: directory `0555`, `SKILL.md` `0444`, manifest entry with the computed `skill_md_sha256`, and manifest rewritten atomically before restoring `0444`. Credential slots outside the foundry remain `0700`/`0600` and are never read, copied, or staged by skill validation.

## 4. Deterministic validation triad

The triad is deterministic: the same inputs produce the same pass/fail and the same error text.

1. **`validate_skills.py --root <pack>`** — verifies registry synchronization, every manifest hash against disk, every `SKILL.md` mode (`0444`), every directory mode (`0555`), and the required headings. Negative cases exit `1` with messages such as `skill_md_sha256 mismatch` or `expected 0444`.
2. **`audit_skill_pack.py --root <pack> --json`** — verifies the pack audit (`ok: true`), the skill count against the manifest entries, and the contract count (`2` in the canonical pack). It is read-only and does not mutate the worktree.
3. **`validate_contracts.py --manifest psi.skill_pack.v1.json --self-test`** — runs the contract selftest (`CONTRACT_SELFTEST=PASS`) and validates entity-pack and capsule fixtures, including forbidden values (`POLICY_BLOCKED`, `allow_llm_verified_promotion: true`, missing boundary locks, non-lowercase SHA-256).

The commit/push gate (`scripts/psi_foundry_gate.py`) is a separate guard, not part of the triad: it requires a clean canonical audit (`Summary: repos=16 dirty=0 stashes=0 unborn=0`), refuses secrets/build artifacts/frozen holds on commit, and requires a clean worktree for push.

## 5. Operating rules

- Default to read-only until a brief passes validation.
- Never execute a skill chosen only from a search result; resolve it through the index or an explicit manifest entry.
- Never edit canonical repositories (`SEC-BOUND-0007`), read `0600` credentials or keys (`SEC-BOUND-0005`), or touch frozen holds (`SEC-BOUND-0009`).
- Never restart or probe live services; use hermetic tests or ephemeral loopback ports.
- Halt and escalate if a requested operation would mutate a canonical repository without sign-off, access a `0600` credential store, or weaken a locked boundary.