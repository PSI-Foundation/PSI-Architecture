# ADR-IP-0001: GTS Modular IP Ownership, Tiered Licensing & Copyleft Quarantine Standard

- **Status:** ACCEPTED & ACTIVE (v1.0 — November 2026)
- **Organization:** Guild Technology Solutions (GTS)
- **Sole IP Title Holder:** Guild Technology Solutions (100% retained copyright, patent, and trademark title)
- **Rule Identifiers:** `IP-01`, `IP-02`, `IP-03`, `IP-04`
- **Machine Enforcement:** FSFE REUSE v3.3 (`REUSE.toml` + `LICENSES/`) + `tools/validate_security_profile.py`

## 1. Separation of IP Title and Outbound License Grants

Guild Technology Solutions strictly separates **intellectual property ownership** from **outbound usage grants**. Publishing open wire schemas (`Tier 1A`) or source-available starter kits (`Tier 1B`) never transfers or dilutes GTS title:

1. **Root `NOTICE` Brand & Trademark Reservation:** Every GTS repository commits a root `NOTICE` asserting *Copyright (c) 2026 Guild Technology Solutions* and excluding GTS trademarks (`Guild Technology Solutions`, `GTS`, `Personal Systems Intelligence`, `PSI`, `Hikari`, `Hikari Enterprise`, `Xrd`, `Xrd Brain`, `Loom`, `PSDL`, `Guild Assurance`, `Guild Linux`, `Guild Environment`) from outbound license grants.
2. **Inbound GTS Contributor License Agreement (CLA):** External contributions require an executed GTS CLA (never a bare DCO), preserving asymmetric owner rights to embed contributions across open Tier 1 and commercial Tier 2 products.
3. **Operator & User Output Carve-Out:** Users and operators retain 100% ownership of their local vaults, prompts, datasets, configurations, and generated research outputs.

## 2. Four-Tier Modular Portfolio Architecture

| Tier ID | Title Holder | SPDX License Expression | Scope & Strategic Role |
| :--- | :--- | :--- | :--- |
| **`TIER_1A_OPEN_CONTRACT`** | 100% GTS | `Apache-2.0` (code/schemas) & `CC-BY-4.0` (specs/ADRs) | Open wire contracts, ADRs, security profile schema, and fail-closed validators (`gts-psi`) enabling zero-lock-in interoperability. |
| **`TIER_1B_SOURCE_AVAILABLE`** | 100% GTS | `FSL-1.1-ALv2` (code) & `LicenseRef-GTS-Docs-NonCompeting` | Public starter kits and research templates (`GTS-AI-Research-System-Template`) converting to `Apache-2.0` after two years while blocking SaaS wrapper resale. |
| **`TIER_2_GTS_PROPRIETARY`** | 100% GTS | `LicenseRef-GTS-Commercial` | Retained commercial orchestration (`Hikari Enterprise`, Workbench Control Center, managed assurance/binhost control planes). |
| **`TIER_3_QUARANTINED`** | Third Parties | `AGPL-3.0-only`, `GPL-2.0-or-later`, `GPL-3.0-or-later`, or Custom EULAs | Optional operator-installed external plugins and restricted-EULA models isolated strictly out-of-process. |

## 3. Mandatory Engineering Airlock Rules (`IP-01`..`IP-04`)

- **Rule `IP-01` (Permissive In-Process Allowlist):** Tier 1A, Tier 1B, and Tier 2 repositories may import in-process third-party libraries exclusively from the approved permissive SPDX allowlist: `Apache-2.0`, `MIT`, `BSD-2-Clause`, `BSD-3-Clause`, `ISC`, `0BSD`, `PSF-2.0`, `Python-2.0`, `Unlicense`.
- **Rule `IP-02` (Zero Copyleft Linking or Vendoring):** In-process imports, static/dynamic linking, copied source files, or Git submodules referencing `AGPL-3.0`, `GPL-*`, or static `LGPL-*` packages (such as `ComfyUI-MosaicRestore` or `DeepMosaics`) are hard CI failures across Tiers 1A, 1B, and 2.
- **Rule `IP-03` (Process & Protocol Airlock):** Tier 3 capabilities execute strictly as separate OS processes or containers communicating over HTTP, WebSocket, stdio MCP JSON-RPC, or `shell=False` argument-array CLI calls using stateless `schemas/hikari_handoff.v1.schema.json` payloads with zero host credentials.
- **Rule `IP-04` (Unbundled Opt-In Distribution):** All Tier 3 entries in `security_profile.yaml` and `schemas/capability_catalog.v1.schema.json` must enforce `bundled_in_gts_release: false` and `default_enabled: false`.

## 4. Sovereign Training Provenance Filter (`training_eligible`)

Every brain, harness, and sealed trajectory (`capability_catalog.v1` and `reb_trajectory.v1`) tracks a boolean `training_eligible` flag. Any Tier 3 tool, proprietary API, or custom-EULA checkpoint whose upstream license restricts derivative model training must set `training_eligible: false` and is mechanically excluded from Wave 5 RLVR training corpora.
