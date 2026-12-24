# Contributing to PSI-Architecture (`gts-psi`)

`gts-psi` is the canonical **Tier 1A Open Wire Contract & Governance** repository of the PSI Foundation, governed by `ADR-IP-0001` and `ADR-SEC-0000`.

## 1. Inbound GTS Contributor License Agreement (CLA) Requirement

Accepting external pull requests into any Guild Technology Solutions (GTS) repository requires an executed **GTS Contributor License Agreement (CLA)** rather than a bare Developer Certificate of Origin (DCO).

Under the GTS CLA, contributors retain copyright in their original work while granting Guild Technology Solutions an irrevocable, perpetual, worldwide, royalty-free right to distribute, relicense, commercialize, and embed contributed modifications across both open Tier 1A/1B repositories and proprietary Tier 2 GTS offerings without restriction.

## 2. Tier 1A Purity & Modular IP Airlock Rules (`ADR-IP-0001`)

1. **100% Tier 1A Artifacts Only:** Code, JSON Schemas, Portage overlay metadata, and validators must be licensed under `Apache-2.0`; architecture specifications, ADRs, and boundary documentation must be licensed under `CC-BY-4.0`. Zero Tier 2 proprietary dependencies may be imported here.
2. **Rule IP-01 (Permissive In-Process Allowlist):** Only approved permissive SPDX dependencies (`Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `PSF-2.0`, `Python-2.0`, `Unlicense`) may be imported in-process.
3. **Rule IP-02 (Zero Copyleft Contamination):** Never link, vendor, copy source from, or attach Git submodules referencing `AGPL-3.0`, `GPL-*`, or static `LGPL-*` packages.

## 3. Mandatory Pre-Merge Verification Gates

Every pull request must pass the fail-closed verification suite prior to the Stage 4 Human Merge Gate:

1. **Gate A (Syntax & Schema):** `python3 -m py_compile tools/validate_security_profile.py` and JSON Schema Draft 2020-12 meta-validation across `schemas/*.v1.schema.json`.
2. **Gate B (Security & IP Profile):** `python3 tools/validate_security_profile.py` (and `reuse lint` where FSFE REUSE CLI is installed) must exit `0`.
3. **Gate C (Offline Unit & Adversarial Negative Tests):** `python3 -m unittest discover -s tests -v` must exit `0` with zero network access (`DENY_ALL`).
4. **Epistemic & Compliance Hygiene (`PSI-RES-OPS-0001`):** Tag material technical claims accurately (`[VERIFIED]`, `[INFERENCE]`, `[UNKNOWN]`) and strictly distinguish `aligned with` / `mapped to` vs. `conformant` vs. `certified`.
