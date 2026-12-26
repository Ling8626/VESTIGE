# VESTIGE (Synapse-Core v2.1.2) Architectural Invariants

> Core engineering constraints for contributors and AI coding agents working on this repository. Full architecture details live in [`docs/ARCHITECTURE_v2.1.md`](./docs/ARCHITECTURE_v2.1.md); contributor setup and PR checklists live in [`CONTRIBUTING.md`](./CONTRIBUTING.md).

## 1. Non-Negotiable Architecture Invariants (`v2.1.2`)
- **Domain-Agnostic Kernel**: Never hardcode domain-specific professions, industries, or vertical jargon into `synapse_core/`. Operate strictly on universal primitives (`Core Self`, `Memory Capsules`, `Entity Sandbox`, 6 cognitive zones, 3 `RigorProfile` levels).
- **Model-Agnostic Foundation**: Storage, immutable versioning, crash recovery, conflict governance, encryption, ACL enforcement, and lexical/graph retrieval MUST function cleanly without any remote LLM API key or external model service.
- **Physical Separation of Code and Vault**: Engine source lives in `<code_root>` and lifelong user memory lives in a strictly non-nested `<vault_root>` (`VaultPathGuard.assert_code_vault_separated`). Human-readable Markdown/YAML/JSONL files (plus encrypted authoritative payloads for `vault_secret`) are the sole source of truth; everything inside `<vault_root>/.synapse/` (`index.db`, FTS5, `vectors.db`, `tx_journal.jsonl`) is a disposable, deterministically rebuildable derived layer.
- **Zero Test Pollution**: All unit and `Memory Evaluation` tests MUST use synthetic fixtures in `tests/fixtures/` and ephemeral `pytest tmp_path` directories. Never touch any real user vault.
- **Stop-on-Conflict Directory Safety**: Always verify target paths before initialization. Never overwrite, clean, migrate, or delete existing user files, and never write runtime data into the legacy placeholder directory `<vault_root>/frozen_capsules/` (D-2 in-place logical freeze).
- **Security & Frontend Hygiene**:
  - Local HTTP/Explorer servers bind strictly to loopback `127.0.0.1` with Bearer token auth, `Host` allowlist, and explicit CORS origins (no wildcard `*`).
  - `web_explorer/` MUST stay 100% self-contained with zero external CDNs, zero `.innerHTML` / `.outerHTML` / `eval`, and zero `localStorage` / `sessionStorage`.
  - Short CLI commands (`synapse doctor`, `synapse rebuild-index`) MUST NOT cold-load heavy web or ML stacks (`starlette`, `uvicorn`, `mcp`, `onnxruntime`, `tokenizers`, `numpy`, `apsw`).
- **Engineering Honesty**: Only document capabilities and benchmarks that have been empirically verified by automated tests.

## 2. Verification Discipline
- Run targeted and full regression suites before committing (`pytest -q tests/unit/` and deterministic `tests/eval_suite/`).
- Validate JavaScript (`node --check web_explorer/*.js`) and macOS launcher scripts (`bash -n` / `zsh -n` on `install.command` and `start_explorer.command`).
- Preserve global lock ordering: `VaultFileLock -> SQLite BEGIN IMMEDIATE`.
