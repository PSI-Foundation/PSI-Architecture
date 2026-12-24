# PSI System Overview (Vendor-Neutral)

SPDX-FileCopyrightText: 2026 Guild Technology Solutions
SPDX-License-Identifier: CC-BY-4.0

This overview describes a Personal Systems Intelligence (PSI) control plane without naming a model provider, hardware vendor, or runtime distribution. Any implementation may substitute its own inference server, vector store, and local model, provided it honors the wire contracts and security boundaries documented here and in `SECURITY_BOUNDARIES.md`.

## 1. Purpose and scope

PSI gives one person a durable, auditable memory and action layer outside model weights. It is local-first and offline-first: the baseline loop must run with Tier 1A components only, without proprietary Tier 2 dependencies and without a network dependency for core operation.

## 2. Trust boundaries

- **Slot 1 — Caller / initiator:** operator CLI, CI runner, or isolated agent harness. Treated as untrusted for privilege purposes.
- **Slot 2 — Transport / IPC relay:** Unix domain socket, stdio MCP channel, loopback HTTP bus, or blind connector. Never a trust boundary.
- **Slot 3 — Local Policy Decision Point:** final authoritative gatekeeper. Compromise of the control plane must not equal compromise of the endpoint.
- **Slot 4 — Human Merge Gate:** the only authority that promotes a slice from verified work to a canonical branch or release.

`Capability != Authority`: a capability grant authorizes a bounded action; it never grants identity, release, or global control.

## 3. Six domains

1. **Identity:** operator credentials, `org_scope_id` isolation, and separate Runtime vs. Release Authority trust chains.
2. **Memory (Xrd Brain):** a normalized relational index plus scoped projections, evidence ledger, and audit history.
3. **Planning:** deterministic Stage 2 decomposition anchored to a plan digest and read-only invariants.
4. **Tools & Capabilities:** a SHA-256 pinned catalog separating cognitive compute from execution harnesses.
5. **Verification:** the offline four-gate circuit breaker and honest preserved/failed/unresolved recording.
6. **Audit:** append-only history and signed trajectories verified offline.

## 4. Data flow

1. A scoped context mask selects memory nodes and evidence for the current operation.
2. The selected state is sent to an inference endpoint as a deterministic, prefix-cached prompt.
3. PSDL rules and read-only invariants gate generation; a four-gate sandbox validates the result.
4. A signed trajectory and assurance record are written to append-only storage.
5. A deterministic watcher promotes verified ground truth only; models never self-promote.

## 5. Persistence and integrity

Relational state is durable and queryable; a cache may hold capsules with a bounded TTL. Context slices are defined at heading-block granularity, not regex over prose. Integrity rests on SHA-256 manifests, monotonic epochs, and DSSE-signed envelopes. Resumes compare local pointers and hashes and classify drift as zero, localized, or semantic contradiction.

## 6. Verification gates

- **Gate A:** syntax and Draft 2020-12 schema meta-validation.
- **Gate B:** security/IP profile validation, including forensic-hold and REUSE checks.
- **Gate C:** unit and adversarial negative tests in an isolated offline namespace.
- **Gate D:** conditional, for slices that alter release artifacts or capability pins.

Any failed slice is recorded honestly and stops promotion. Three failed retries are the trip point before the Stage 4 Human Merge Gate.

## 7. Non-goals and limits

This overview does not claim certification, production readiness for every deployment, or equivalence to any commercial product. It contains no Tier 2 source, no secrets, and no workstation-specific paths. Model weights are not a security boundary; prompt text is not an authorization mechanism.

## 8. Related documents

- `docs/spec/PSI-CONTROL-PLANE-v1.md`
- `docs/spec/PSI-RES-OPS-0001.md`
- `docs/spec/COMPLIANCE-CROSSWALK.md`
- `docs/adr/ADR-SEC-0000.md`
- `docs/adr/ADR-IP-0001.md`
- `security/SECURITY_BOUNDARIES.md`
