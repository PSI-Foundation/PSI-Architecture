# PSI & Hikari: Standards, Security & IP Compliance Crosswalk

- **Status:** CANONICAL GOVERNANCE CROSSWALK (November 2026)
- **Organization:** Guild Technology Solutions (GTS)
- **Canonical Anchors:** `ADR-SEC-0000`, `ADR-IP-0001`, `PSI-CONTROL-PLANE-v1`, `PSI-RES-OPS-0001`, `gts.security.boundaries/v1.1`, `psi.reb.trajectory/v1.0`

## 1. Mandatory Claim-Language Boundaries (`PSI-RES-OPS-0001`)

All GTS repositories, specifications, and security questionnaires enforce four strict claim tiers:

| Claim Term | Permitted Scope | GTS Ecosystem Examples |
| :--- | :--- | :--- |
| **`Aligned With` / `Mapped To`** | Technical controls satisfy framework objectives without an accredited external audit. | NIST CAISI 2026, NIST SP 800-218 / 800-218A, NIST SP 800-207, NIST SP 800-53 Rev. 5, MITRE ATLAS v2026.09, OWASP LLM & Agentic Top 10 (2026), ISO/IEC 42001:2023, EU AI Act readiness. |
| **`Mechanically Verified` / `Conformant`** | Deterministic CI checks, cryptographic verifiers, or formal public self-certification validate compliance on build. | JSON Schema Draft 2020-12 (`validate_security_profile.py`), FSFE REUSE v3.3 (`REUSE.toml` + `reuse lint`), SLSA v1.2 + Sigstore (`cosign verify-blob --bundle`), OpenChain ISO/IEC 5230:2020 upon completed checklist. |
| **`Built On` / `Implements`** | Software directly implements or compiles to a wire protocol, policy engine, or kernel ABI. | MCP (`2026-07-28`) over JSON-RPC 2.0, SPDX 3.0 identifiers, Apache-2.0 Cedar, Linux Landlock LSM (ABI v6+), `seccomp-bpf`, KVM, FIDO2/WebAuthn. |
| **`Certified`** | **Strictly prohibited** unless GTS holds an active scoped certificate from an accredited third-party assessment body. | Reserved exclusively for future third-party conformity audits (zero `certified` claims permitted today). |

## 2. Master Security Boundary Crosswalk (`ADR-SEC-0000`)

| GTS Rule ID | Profile(s) | MITRE ATLAS (v2026.09) | OWASP 2026 (LLM / Agentic) | NIST (SP 800-53 / 207 / 218 / 218A) | Protocol / Safety Alignment |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`SEC-BOUND-0001`** Zero Universal Shell / Pinned Tuples | A | `AML.M0037`; Poisoned MCP mitigation | `LLM03`, `LLM04`, `ASI02`, `ASI04`, `ASI05` | `AC-6`, `CM-7`, SP 800-207 PEP | MCP `2026-07-28` typed tools; POLA; OWASP ACS AgBOM |
| **`SEC-BOUND-0002`** Local Policy Engine (PDP) | A | `AML.M0037` (Externalized authorization) | `LLM01`, `LLM03`, `ASI03`, `ASI10` | SP 800-207 PDP/PEP, SP 800-162 ABAC, `AC-3` | NIST CAISI Agent Authz; Apache-2.0 Cedar; Landlock ABI v6+ |
| **`SEC-BOUND-0003`** Isolated Cryptographic Contexts | D (Adapted C) | Cross-tenant & lateral movement block | `LLM02`, `ASI03`, `ASI07` | `SC-12`, `SC-13`, `AC-4`, SP 800-207 | ISO/IEC 27001 (`A.8.24`) alignment; KVM/namespace isolation |
| **`SEC-BOUND-0004`** Short-Lived Capability Envelopes | B | `AML.M0037`, `AML.M0038` (Scope Drift) | `LLM03`, `ASI03`, `ASI07` | `IA-2`, `AC-12`, SP 800-207 per-task authz | MCP `2026-07-28` stateless task handles; POLA |
| **`SEC-BOUND-0005`** Independent Trust Chains | B + D | Supply-chain & weight tamper mitigation | `LLM04`, `LLM05`, `ASI04` | `AC-5`, SP 800-218A `PS.1.1`/`PS.2.1`, SSDF `PS.2` | SLSA v1.2 (Source + Build); Sigstore DSSE (`.sigstore.json`); OpenPGP |
| **`SEC-BOUND-0006`** Ring-Based Rollout Isolation | C | Corrupted update blast-radius cap | `LLM04`, `ASI04` | `CM-3`, SSDF `RV.2`/`PW.9` | ISO/IEC 42001 change control alignment; Guild Linux Portage rings |
| **`SEC-BOUND-0007`** High-Risk Ceremony / Dual Control | C | Unilateral rogue policy shift block | `ASI03`, `ASI10` | `AC-5`, SP 800-218A `PS.1.3` | FIDO2/WebAuthn hardware touch; EU AI Act Art. 14 Human Oversight |
| **`SEC-BOUND-0008`** Strict Hub-and-Spoke Isolation | D | Cross-tenant exfiltration block | `LLM02`, `ASI07` | `SC-7`, `AC-4`, SP 800-207 micro-segmentation | ISO/IEC 27001 (`A.8.22`) network segregation alignment |
| **`SEC-BOUND-0009`** Emergency Cut-Off Switches | A / C | Rogue agent halt (`AML.M0037`) | `LLM06`, `ASI10` | `CP-10`, `IR-4`, `SI-17` | EU AI Act intervention readiness; 4-Gate Circuit Breaker cap |
| **`SEC-BOUND-0010`** Component Blast Radius Matrix | A | Adversarial impact triage | All `LLM01..08` / `ASI` prioritization | `RA-3`, `SA-11`, SSDF `PO.3`/`PW.1` | STAMP/STPA hazard analysis; ISO/IEC 42001 risk assessment alignment |

## 3. Modular IP & Supply-Chain Crosswalk (`ADR-IP-0001`)

| GTS IP Rule / Tier | Technical Enforcement Mechanism | Mapped Standard / Specification |
| :--- | :--- | :--- |
| **Rule `IP-01` (Permissive Allowlist)** | `validate_security_profile.py` restricts in-process dependencies to `Apache-2.0`, `MIT`, `BSD-2/3-Clause`, `ISC`, `0BSD`, `PSF-2.0`, `Python-2.0`, `Unlicense`. | SPDX 3.0 (ISO/IEC 5962:2021); OpenChain (ISO/IEC 5230:2020) alignment. |
| **Rule `IP-02` (Zero Copyleft Linking)** | Hard CI failure on in-process `AGPL-3.0`, `GPL-*`, or static `LGPL-*` manifests or submodules. | FSFE REUSE v3.3 (`REUSE.toml`); OpenChain inbound license gates. |
| **Rule `IP-03` (Out-of-Process Airlock)** | Stateless `hikari_handoff.v1` IPC over HTTP/WS/MCP or `shell=False` argv arrays. | MCP `2026-07-28` stateless envelopes; NIST SP 800-207 process isolation. |
| **Rule `IP-04` (Unbundled Tier 3)** | `bundled_in_gts_release: false`, `default_enabled: false`, and `training_eligible: false` on Tier 3 entries. | SPDX 3.0 AI & Dataset BOMs; NIST SP 800-218A `PW.4.4`. |
| **Tier 1A + `NOTICE` + GTS CLA** | `Apache-2.0` / `CC-BY-4.0` wire contracts with explicit GTS trademark exclusion and inbound CLA. | REUSE v3.3; standard trademark/license separation governance. |
| **Tier 1B (`FSL-1.1-ALv2`)** | Source-available starter kits converting to `Apache-2.0` after 2 years. | Functional Source License (`FSL-1.1-ALv2`) SPDX identifier. |

## 4. Lifecycle, OS & Non-RLHF Pipeline Alignment

- **Stage 1–4 Closed-Loop Pipeline:** Aligned with STAMP/STPA, DSM, ISO/IEC/IEEE 15288, NIST SP 800-218 (SSDF `PW.1`, `PW.7`, `PW.8`), Formal Methods (`TLA+`, `Kani`, `Lean 4`, `Hypothesis`), SLSA v1.2, Sigstore DSSE v0.3.x, ISO/IEC 42001:2023, and EU AI Act (Regulation (EU) 2024/1689 as amended by Omnibus Regulation (EU) 2026/1744) technical documentation, logging, robustness, and human-oversight articles.
- **Xrd Brain Continuity Engine:** Aligned with MITRE ATLAS `AML.M0038` (Scope Drift Detection) and Context Poisoning mitigations (`chk_no_llm_verified_promotion`), plus OWASP `LLM02`, `LLM06`, and `LLM08`.
- **Guild Linux (`physical-reference-001`):** Aligned with CIS Linux Benchmarks, NIST SP 800-53 (`CM-7`, `SC-7`), hardened Portage `CFLAGS`, GPG `binpkg-signing`, KVM compartments, and 17-part `gts-network-hardening`.
- **Wave 5 Sovereign Non-RLHF RLVR:** Aligned with NIST SP 800-218A (`PW.3`, `PS.1`, `PS.2`, `PW.4.4`), SPDX 3.0 AI/Dataset BOMs, and OWASP `LLM05`.
