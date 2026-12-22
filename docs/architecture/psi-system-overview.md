# PSI System & Runtime Architecture Overview

**License:** CC-BY-4.0 (`LICENSE-DOCS`)

## Core Subsystems

- **Host OS & Package Layer:** Gentoo / Portage system management with custom overlays and container-isolated execution workflows.
- **Local Inference:** Local Ollama endpoint on `127.0.0.1:11435` serving `Qwen3.6-35B-A3B-Uncensored-Genesis-Hermes-V6-GGUF:Q8_0` across GPU/offload resources.
- **Hot Model Storage:** Heavy active models (`90G` LLM + `13G` speech) kept on root NVMe (`/home/operator/.local/share/hikari/models/llm` and speech assets) for low-latency generation.

## Isolation & Safety Boundaries

- **Read-Only Source Inspection:** Mount source trees read-only (`:ro`) during repository triage and audit runs; never alter forensic holds.
- **Scoped Agent Writes:** Run agent containers with `--network=host` when reaching local loopback services, and restrict writable paths via `HERMES_WRITE_SAFE_ROOT=/opt/data:/reports` (with `/var/lib/gts-ai/triage-reports` on the host).
- **Checkpointed Worktrees:** Snapshot active multi-file changes onto dedicated branches (such as `Hikari-Core` on `wip/voice-subsystem` at `c1b45cf`) and exclude machine-local artifacts via `.git/info/exclude` (as in `Daimyo` on `slice-4-tactical-ux-force-fidelity`).
