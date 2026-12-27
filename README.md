# VESTIGE

> *What remains of who we were.*
> Powered by the **Synapse-Core v2.1.2** local-first, model-agnostic lifelong cognitive memory kernel.

**English** | [简体中文](./README_zh.md)

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/badge/Release-v2.2.0-a78bfa.svg)](https://github.com/Ling8626/VESTIGE/releases/tag/v2.2.0)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](./pyproject.toml)
[![Schema](https://img.shields.io/badge/Schema-v2.1.2-22c55e.svg)](./docs/ARCHITECTURE_v2.1.md)

---

## Why VESTIGE / Synapse-Core?

Most AI memory tools trap your personal knowledge inside proprietary cloud vector databases or opaque SQLite blobs. When a model changes, a cloud service shuts down, or an index corrupts, your memory disappears.

**VESTIGE** (running on the **Synapse-Core v2.1.2** engine) inverts that design:

- **Local-First & Model-Agnostic**: Works completely offline without any mandatory LLM API keys. Storage, immutable versioning, crash recovery, governance, encryption, and lexical/graph retrieval run locally on your machine.
- **Authoritative Open Files + Disposable Derived Layer**: Human-readable Markdown (YAML frontmatter), `capsule.yaml`, and append-only `audit/{state_events,feedback}.jsonl` are the **sole source of truth**. Everything under `<vault_root>/.synapse/` (`index.db`, FTS5, `vectors.db`, `tx_journal.jsonl`) is disposable and deterministically rebuildable via `synapse rebuild-index`.
- **Cognitive Governance & Rigor**: Organizes memory across **6 Cognitive Zones** (`working`, `episodic`, `factual`, `preference`, `summary`, `procedural`) and **3 Rigor Profiles** (`strict`, `balanced`, `fluid`), with `Core Self` promotion gates, `Entity Sandbox` isolation, conflict routing, review inbox approvals, and append-only rollback.
- **Immutable Version Chains & Crash Safety**: Never overwrites historical memory in place (`supersedes` / `reverted_from`), coordinates cross-process access via `VaultFileLock -> SQLite BEGIN IMMEDIATE`, runs automatic startup crash recovery on `TransactionalStore.open()`, and verifies health via a read-only 6-point `Memory Doctor`.
- **Defense-in-Depth Security**: Per-record HKDF-SHA256 + AES-256-GCM envelope encryption for `vault_secret` records (excluded from FTS5, vectors, HTTP, and MCP), Credential Firewall against plaintext secrets, and server-side `CallerGuard` enforcing 100% ACL parity across **Python SDK**, **REST API**, **Explorer API**, and **MCP Server (8 tools)**.
- **Zero-CDN 3D Memory Universe & Bidirectional Web Explorer (`v2.2.0`)**: Pure HTML/CSS/Vanilla JS + local WebGL 2 shaders (`web_explorer/`)—explore authorized active memories as an interactive 3D starfield with procedural nebula, Orbit/Free-Flight controls, UTC creation-time scrubber & playback, `⌘K` search, adaptive quality + automatic WebGL fallback, and one-click bidirectional jumps into the dual-theme (dark/light) Workbench (Dashboard + Conflict Inbox + 6-point Doctor, Six-Zone Archive + Entity Timeline, 2D Ego-Graph + read-only `+N days` ACT-R decay simulator)—zero external CDNs, zero `.innerHTML`, zero `localStorage`.

---

## Architecture Overview

```mermaid
flowchart TB
    subgraph Interfaces["Interfaces (100% CallerGuard ACL Parity)"]
        CLI["CLI (synapse doctor / rebuild-index)"]
        SDK["Python SDK (MemoryOS)"]
        REST["Loopback REST & Explorer API (127.0.0.1)"]
        MCP["Standard stdio MCP Server (8 Tools)"]
        UI["Zero-CDN 3D Memory Universe & Workbench (WebGL 2, Dark/Light)"]
    end

    subgraph Kernel["Cognitive Governance & Retrieval"]
        MK["MemoryKernel (Rigor / Conflict / Review Inbox / Rollback)"]
        HR["4-Stage Hybrid Search (FTS5 + sqlite-vec + 2-Hop Graph + ACT-R)"]
        DG["Context Digest & Negative Feedback Stop-Loss"]
        CL["Consolidation (Sleep Protocol / Career Distiller / Model Migrator)"]
    end

    subgraph Storage["Transactional Storage & Crypto"]
        TS["TransactionalStore (VaultFileLock -> SQLite BEGIN IMMEDIATE)"]
        SR["SyncReconciler & CrashRecoveryEngine"]
        CR["VaultKeyManager (HKDF-SHA256 + AES-256-GCM)"]
    end

    subgraph Disk["Physically Separated Directories"]
        AUTH["Authoritative Vault (<vault_root>: Markdown / YAML / JSONL / Encrypted Secrets)"]
        DERIV["Disposable Derived Layer (<vault_root>/.synapse: index.db / vectors.db / tx_journal.jsonl)"]
    end

    UI --> REST
    CLI --> Storage
    SDK --> Kernel
    REST --> Kernel
    MCP --> Kernel
    Kernel --> Storage
    Storage --> AUTH
    Storage --> DERIV
    AUTH -. "synapse rebuild-index" .-> DERIV
```

Detailed protocol and math specifications are documented in [`docs/ARCHITECTURE_v2.1.md`](./docs/ARCHITECTURE_v2.1.md).

---

## 60-Second Quick Start

> **Important**: Keep `<code_root>` and `<vault_root>` in physically separate, non-nested directories (`VaultPathGuard.assert_code_vault_separated`).

### 1. Install (Python 3.12+)

```bash
git clone https://github.com/Ling8626/VESTIGE.git
cd VESTIGE
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

*(On macOS, you can also run `./install.command`.)*

### 2. Initialize a Separated Vault & Generate Token Hashes

```bash
export SYNAPSE_VAULT_PATH="$HOME/Synapse-Memory-Vault"
mkdir -p "$SYNAPSE_VAULT_PATH"/{core_self,capsules,review_inbox,backups,audit}
cp examples/vault.yaml.example "$SYNAPSE_VAULT_PATH/vault.yaml"
chmod 600 "$SYNAPSE_VAULT_PATH/vault.yaml"

# Generate a high-entropy Bearer token and its SHA-256 digest:
python3 -c 'import hashlib, secrets; t = secrets.token_urlsafe(32); print("TOKEN:", t); print("SHA256:", hashlib.sha256(t.encode()).hexdigest())'
```

Replace the `<REPLACE_WITH_64_HEX_SHA256_...>` placeholders in `$SYNAPSE_VAULT_PATH/vault.yaml` with your generated SHA-256 digests (keep the raw token in your password manager—never write plaintext tokens to disk).

### 3. Rebuild Derived Index & Run 6-Point Memory Doctor

```bash
synapse rebuild-index --vault "$SYNAPSE_VAULT_PATH" --json
synapse doctor --vault "$SYNAPSE_VAULT_PATH" --json
```

### 4. Launch Local Web Explorer (`127.0.0.1` Loopback Only)

Terminal 1 — Explorer API (`127.0.0.1:8765`):

```bash
synapse-explorer \
  --vault "$SYNAPSE_VAULT_PATH" \
  --host 127.0.0.1 \
  --port 8765 \
  --allowed-origin http://127.0.0.1:8766
```

Terminal 2 — Static UI (`127.0.0.1:8766`):

```bash
python3 -m http.server 8766 --bind 127.0.0.1 --directory web_explorer
```

Open `http://127.0.0.1:8766/`, enter your `owner_human` Bearer token in memory, and click **Connect** to enter the 3D Memory Universe (or switch seamlessly to the Workbench).

### 5. Connect AI Tools via MCP (Claude / Cursor / Windsurf / VS Code / Codex / Gemini)

VESTIGE provides a standard `stdio` MCP server (`synapse-mcp` / `python -m synapse_core.interfaces.mcp_server`) so multiple AI tools can safely share the same local Memory-Vault concurrently with per-client least-privilege ACLs:

| AI Tool / Host | Config File / Command | Format |
| :--- | :--- | :--- |
| **Claude Desktop** | `claude_desktop_config.json` | `mcpServers` JSON |
| **Claude Code** | `claude mcp add --scope user synapse-core ...` or `.mcp.json` | CLI / `mcpServers` JSON |
| **Cursor** | `~/.cursor/mcp.json` or `.cursor/mcp.json` | `mcpServers` JSON |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` JSON |
| **VS Code (Copilot)** | `.vscode/mcp.json` | `servers` (`type: "stdio"`) JSON |
| **Codex CLI** | `~/.codex/config.toml` | `[mcp_servers.synapse-core]` TOML |
| **Gemini CLI / Generic** | `~/.gemini/settings.json` / `mcp_config.json` | `mcpServers` JSON |

Copy [`examples/mcp_config.example.json`](./examples/mcp_config.example.json), replace `/path/to/VESTIGE` and `/path/to/Synapse-Memory-Vault` with absolute paths, and bind `--caller-profile` to a profile defined in `vault.yaml`.

- **8 Governance-Enforced MCP Tools**: `memory_digest`, `memory_retain`, `memory_recall`, `memory_feedback`, `memory_inspect_entity`, `memory_doctor`, `memory_sleep_prepare`, `memory_sleep_commit`.
- **Full Step-by-Step Guide (copy-paste configs, multi-agent profiles, recommended agent rules & troubleshooting)**: see **[`docs/MCP_INTEGRATION.md`](./docs/MCP_INTEGRATION.md)** ([中文版](./docs/MCP_INTEGRATION_zh.md)).

---

## Verified Evaluation & Performance Baselines

All figures below were empirically measured on **Apple M1 Pro (10-core, 16 GiB RAM, macOS, `onnxruntime CPUExecutionProvider`)** via automated suites in `tests/eval_suite/`:

| Benchmark / Gate | Scope & Conditions | Verified Result |
| :--- | :--- | :--- |
| **Eval-1 ~ Eval-4b** | Deterministic rebuild, 22 crash-injection recoveries, 144 cognitive/ACL/crypto assertions, MCP vs REST vs SDK parity | **100% PASS** (`0` ACL bypasses, `0` secret leaks) |
| **Scale Stress (`N = 10,000`)** | 10,000 real Markdown nodes across 5 capsules (`test_scale_perf.py`) | `rebuild-index` ~23.5–26.5 s; `doctor` ~16–18.5 s (`0` errors); FTS5 lexical P95 `< 3 ms`; 1–2 hop Ego-Graph P95 `~5 ms`; Peak RSS ~124–144 MiB |
| **Eval-6 Hybrid IR (`bge-m3-onnx-int8-v1`)** | 252 isolated nodes, 88 pos / 44 neg / 19 near-model queries, 1024-dim int8 ONNX (~542 MiB, **default D-4 model**) | Locked `FPR_neg = 0.0000`, `near_model_hybrid_fpr = 0.0000`; raw ranking `Recall@5 = 0.9432`, ZH-EN cross-lingual `1.0000 (18/18)`; Hybrid P95 **`34.86 ms`** |
| **Eval-6 Hybrid IR (`multilingual-e5-small-onnx-int8-v1`)** | Same isolated corpus, 384-dim int8 ONNX (~113 MiB, low-memory hot-swap alternative) | Raw ranking `Recall@5 = 0.7727`; Hybrid P95 **`18.56 ms`** |
| **3D WebGL 2 Memory Universe (`v2.2.0`)** | Chrome headless + ANGLE Metal on synthetic vaults (`0` to `10,000` stars, `1440 × 900`, Auto quality) | ~60 FPS (`P95` frame interval `17.0–18.4 ms`), `0.23 s` to first visible starfield / `7.08 s` full 8,580 active nodes paginated load, `0` unfreed tracked GL objects on dispose |
| **Multi-Process & Vector Migration** | `spawn` multi-writer concurrency + `384d <-> 1024d` lossless re-embedding (`test_multi_agent_and_migration.py`) | `0` deadlocks, `0` SIGBUS, **100% authoritative SHA-256 unchanged** |

*Note: Offline ONNX model weights are not bundled in Git. Place local quantized ONNX models under `~/.cache/synapse_models/<model_gen_id>/` when enabling neural vector retrieval; lexical FTS5, graph, governance, crypto, and Explorer work out of the box without neural weights.*

---

## Security Model

- All HTTP endpoints bind strictly to `127.0.0.1`, enforce `Host` loopback allowlisting and explicit CORS origins (no `*`), and require `Authorization: Bearer <token>`.
- `vault_secret` payloads are encrypted per-record (HKDF-SHA256 + AES-256-GCM) and are unconditionally blocked from FTS5, `sqlite-vec`, HTTP, and MCP.
- `MemoryOS` (in-process Python SDK) enforces `CallerGuard` capability parity within the Python interpreter; use process-isolated MCP or loopback REST for untrusted hosts.

See [`SECURITY.md`](./SECURITY.md) for full details and vulnerability reporting, and [`CONTRIBUTING.md`](./CONTRIBUTING.md) for contributor guidelines.

---

## License

Copyright 2026 ALing. Licensed under the **Apache License, Version 2.0** — see [`LICENSE`](./LICENSE).
