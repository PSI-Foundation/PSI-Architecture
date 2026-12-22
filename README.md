# gts-psi

Personal Systems Intelligence (PSI) architecture, Gentoo/Portage overlay tooling,
and Docker-isolated agent workflows.

## Licensing

- **Code, Portage Overlay & Container Workflows:** Apache-2.0 (`LICENSE`)
- **Architecture Specs & Operational Documentation:** CC-BY-4.0 (`LICENSE-DOCS`)

## Runtime & Safety Invariants

- **Local Inference:** Ollama on `127.0.0.1:11435` (`Qwen3.6-35B-A3B-Uncensored-Genesis-Hermes-V6-GGUF:Q8_0`), keeping hot models (`90G` LLM + `13G` speech) on root NVMe.
- **Container Isolation:** Use `--network=host` for local host loopback reachability, mount source trees read-only (`:ro`) during inspection/triage, leave forensic holds untouched, and scope container writes via `HERMES_WRITE_SAFE_ROOT=/opt/data:/reports`.
