# Changelog

All notable changes to **VESTIGE** (powered by the **Synapse-Core** cognitive memory kernel) are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), aligned with schema and architecture version `2.1.2`.

## [2.2.0] - 2026-12-27 (3D WebGL 2 Memory Universe & Web Explorer Redesign)

### Highlights (Zero Backend / Schema Breaking Changes — `schema_version` remains `"2.1.2"`)
- **3D WebGL 2 Memory Universe (`universe-gl.js`, `universe-space.js`, `universe-controls.js`, `universe.js`, `catalogue.js`)**:
  - Procedural 3D nebula cubemap and 48,000 far-field background stardust rendered entirely locally with WebGL 2 shaders (zero external assets/CDNs).
  - Deterministic spatial layout anchored by cognitive zone, capsule, and stable node ID (stable across paging and additions; supports 10,000+ stars at ~60 FPS on Apple M1 Pro).
  - Orbit and Free-Flight camera navigation (`WASD` / `Q` / `E` / `Shift`, mouse drag, trackpad/touch pinch & pan, double-click star focus, `Space` home, `H` immersive mode, `Esc` stepped exit).
  - `⌘K` / `Ctrl+K` live search, keyboard-accessible paginated memory list, ~450 ms dwell 1-hop relation preview, and adaptive graphics quality scaling (`Auto / High / Balanced / Saver`) with automatic WebGL context-loss fallback to the 2D Workbench.
- **UTC Creation-Time Explorer (`chronology.js`, `chronology.css`)**:
  - Read-only creation-time range filter, 112-bin density histogram, scrub slider, single-day filter, and `0.5×`–`4×` playback over currently visible active memories, using unified off-axis perspective framing for rendering, labels, and hit-picking.
- **Redesigned Connection Shell & Bidirectional Workbench (`shell.js`, `workspace.js`, `vestige.svg`, `tokens.css`)**:
  - Dedicated dark-sky connection screen with configurable timeout, default-address recovery, and strict in-memory credential closure (`workspace.js`).
  - Explicit confirmation modals before review adjudications and append-only rollbacks; deferred on-demand Memory Doctor loading during initial connection for fast startup on large vaults.
  - Bidirectional navigation between 3D Memory Universe and 2D Workbench (Dashboard, Six-Zone Archive, Entity Version Timeline, 2D Ego-Graph, Read-Only ACT-R Decay Simulator, Review Inbox, and 6-Point Memory Doctor), with dark/light themes and responsive layouts down to 390 px.
- **Security & Testing**:
  - Preserves 100% of v2.1.2 security invariants: strict CSP, zero external CDNs, zero `.innerHTML` / `eval`, zero `localStorage` / `sessionStorage`, loopback-only `127.0.0.1` API calls, and zero exposure of `vault_secret` records in the 3D Universe.
  - Added 4 zero-dependency Node.js/pytest frontend test suites (`test_explorer_foundation.py`, `test_explorer_universe.py`, `test_explorer_catalogue.py`, `test_explorer_time.py`) and updated CI to syntax-check all 12 JavaScript modules.

## [2.1.2] - 2026-12-26 (Initial Open-Source Release)

### Core Architecture & Storage Engine
- **Authoritative Open-File Layer + Rebuildable Derived Index**: Human-readable Markdown (YAML frontmatter), `capsule.yaml`, and append-only `audit/{state_events,feedback}.jsonl` serve as the sole source of truth; `.synapse/index.db` (SQLite WAL + FTS5) and `.synapse/vectors.db` (`sqlite-vec`) are fully disposable and deterministically rebuildable via `synapse rebuild-index`.
- **Immutable Append-Only Versioning & Deterministic Projection**: Version chains (`supersedes`, `reverted_from`) with non-cyclic graph invariants and deterministic state replay.
- **Crash-Safe 7-Step Atomic Persistence & Startup Recovery**: Cross-process `VaultFileLock -> SQLite BEGIN IMMEDIATE` lock ordering, `tx_journal.jsonl` crash recovery on `TransactionalStore.open()`, and incremental SHA-256 `SyncReconciler`.
- **Read-Only 6-Point Memory Doctor & Snapshot Backup/Restore**: `synapse doctor` validates ledger-to-index SHA-256 parity, version chain integrity, `strict` provenance completeness, local attachment/reference integrity, source content drift, and review inbox health.

### Cognitive Governance & Security
- **6 Cognitive Zones & 3 Rigor Profiles**: `working`, `episodic`, `factual`, `preference`, `summary`, `procedural` across `strict`, `balanced`, and `fluid` capsules, plus `Core Self` promotion gates and `Entity Sandbox` isolation.
- **Conflict Router & Review Inbox**: Automatic slot conflict detection, active context overrides (`[ACTIVE_CONTEXT_OVERRIDE]` + `[ENTITY_DEFAULT]` folding), human approval/rejection workflows, and append-only rollback.
- **Per-Record Envelope Encryption (`vault_secret`)**: HKDF-SHA256 + AES-256-GCM encryption for secret payloads with macOS Keychain / Recovery Key lifecycle, locked-state opaque stubs, and zero leakage into FTS5, vectors, or HTTP/MCP interfaces.
- **Defense-in-Depth Access Control**: Server-side `CallerRegistry` + unforgeable `VerifiedCaller` + `CallerGuard` enforcing identical ACL parity across Python SDK, local REST API, Explorer API, and MCP Server, backed by the Credential Firewall.

### Hybrid Retrieval, Interfaces & Consolidation
- **4-Stage Hybrid Retrieval & Spreading Activation**: CJK/model-aware FTS5 lexical channel + offline ONNX `sqlite-vec` semantic channel (`bge-m3-onnx-int8-v1` default / `multilingual-e5-small-onnx-int8-v1` low-memory alternative) + 1-2 hop controlled strong-edge spreading activation + selective ACT-R decay + calibrated `theta_hybrid` filtering.
- **Context Digest & Negative Feedback Loop**: Token-budgeted `memory_digest` with passive `context_triggers` and immediate `wrong` feedback stop-loss persisted through `rebuild-index`.
- **Standard Interfaces**: Python Native SDK (`MemoryOS`), local-only Starlette/Uvicorn REST & Explorer API (`127.0.0.1` loopback, Host allowlist, strict CORS, Bearer auth), standard stdio MCP Server (`8` tools bound to `--caller-profile`), lightweight CLI (`synapse`, `synapse-mcp`, `synapse-explorer`), and read-only JSONL adapter.
- **Self-Contained Dual-Theme 3-Column Web Explorer**: Pure HTML/CSS/Vanilla JS (`web_explorer/`) with zero external CDNs, zero `innerHTML`, zero `localStorage`, dark/light in-memory theme switch, Dashboard + Conflict Inbox + 6-point Doctor, Six-Zone Archive + Entity Timeline, and Local Ego-Graph + read-only `+N days` forgetting simulator.
- **Lifelong Consolidation & Evolution Contracts**: Zero-API-key host-driven Sleep Consolidation protocol, Career Distiller with anti-overgeneralization guardrails and D-2 in-place logical freeze, multi-process concurrent access & `384d <-> 1024d` lossless vector migration, multimodal attachment integrity verification, and pure-logic trigger cooldown/quiet-hours/daily-cap simulator.
