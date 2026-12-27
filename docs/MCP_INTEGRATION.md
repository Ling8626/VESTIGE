# Connecting AI Tools to VESTIGE via MCP

**English** | [简体中文](./MCP_INTEGRATION_zh.md)

VESTIGE (powered by **Synapse-Core v2.1.2**) ships a standard **Model Context Protocol (MCP)** `stdio` server (`synapse-mcp` / `python -m synapse_core.interfaces.mcp_server`). Any MCP-compatible AI host—Claude Desktop, Claude Code, Cursor, Windsurf, VS Code, Codex CLI, Gemini CLI, and custom agents—can share the **exact same local Memory-Vault** concurrently, coordinated safely via `.synapse/vault.lock`.

---

## 1. Prerequisites

1. **Install VESTIGE** in a dedicated `<code_root>` directory (e.g., `/path/to/VESTIGE`):
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e .
   ```
2. **Prepare a physically separated `<vault_root>`** (never nested inside `<code_root>`), with `vault.yaml` (`chmod 600`) defining a **least-privilege caller profile** for each AI tool (see [`examples/vault.yaml.example`](../examples/vault.yaml.example)):
   ```yaml
   schema_version: "2.1.2"
   caller_profiles:
     - profile_id: agent_assistant
       allowed_capsules: ["cap_work", "cap_personal", "cap_learning"]
       max_privacy_level: personal
       allow_write: true
       allow_frozen_read: false
       allow_secret_unlock: false
       is_human: false
       token_sha256: "<64_HEX_SHA256_DIGEST>"
   ```
   > **Multi-Host Best Practice**: Create a separate `profile_id` per AI client (for example `agent_claude`, `agent_cursor`, `agent_codex`) so each tool gets only the capsules it needs and provenance remains auditable.
3. **Verify your vault before connecting**:
   ```bash
   /path/to/VESTIGE/.venv/bin/synapse doctor --vault /path/to/Synapse-Memory-Vault --json
   ```

---

## 2. How Startup-Bound MCP Security Works

- `--caller-profile` is bound **permanently at server process startup** from `<vault_root>/vault.yaml`.
- All tool schemas set `additionalProperties: false` and reject any client-injected privilege fields (`allow_write`, `is_human`, `allow_frozen_read`, `source: "human"`, etc.).
- `vault_secret` records are **unconditionally blocked** over MCP; plaintext secrets are intercepted by the Credential Firewall.
- Multiple AI tools can connect to the same vault simultaneously—cross-process writes serialize through `VaultFileLock -> SQLite BEGIN IMMEDIATE`.

---

## 3. Configuration by AI Tool

> **Important**: Always use **absolute paths** in MCP config files (most MCP hosts do not expand `~` or `$HOME`). Replace `/path/to/VESTIGE` and `/path/to/Synapse-Memory-Vault` with your actual directories.

### Claude Desktop

Edit your Claude Desktop config file:
- **macOS**: `~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**: `~/.config/Claude/claude_desktop_config.json`
- **Windows**: `%APPDATA%\Claude\claude_desktop_config.json`

```json
{
  "mcpServers": {
    "synapse-core": {
      "command": "/path/to/VESTIGE/.venv/bin/python",
      "args": [
        "-m",
        "synapse_core.interfaces.mcp_server",
        "--vault",
        "/path/to/Synapse-Memory-Vault",
        "--code-root",
        "/path/to/VESTIGE",
        "--caller-profile",
        "agent_assistant"
      ],
      "env": {
        "PYTHONPATH": "/path/to/VESTIGE"
      }
    }
  }
}
```

Restart Claude Desktop to load the tools.

### Claude Code (CLI)

Register via CLI (user scope):

```bash
claude mcp add --scope user synapse-core \
  -e PYTHONPATH=/path/to/VESTIGE \
  -- /path/to/VESTIGE/.venv/bin/python \
  -m synapse_core.interfaces.mcp_server \
  --vault /path/to/Synapse-Memory-Vault \
  --code-root /path/to/VESTIGE \
  --caller-profile agent_assistant
```

Or add the same `mcpServers` JSON block to `.mcp.json` in a workspace.

### Cursor

Add to `~/.cursor/mcp.json` (global) or `<project>/.cursor/mcp.json` (project):

```json
{
  "mcpServers": {
    "synapse-core": {
      "command": "/path/to/VESTIGE/.venv/bin/python",
      "args": [
        "-m",
        "synapse_core.interfaces.mcp_server",
        "--vault",
        "/path/to/Synapse-Memory-Vault",
        "--code-root",
        "/path/to/VESTIGE",
        "--caller-profile",
        "agent_assistant"
      ],
      "env": {
        "PYTHONPATH": "/path/to/VESTIGE"
      }
    }
  }
}
```

Reload MCP servers in **Cursor Settings → Tools & MCP**.

### Windsurf

Add the same `mcpServers` JSON block to `~/.codeium/windsurf/mcp_config.json`, then click **Refresh** in the MCP panel.

### VS Code (Copilot MCP)

Create `.vscode/mcp.json` (note VS Code uses `"servers"` with `"type": "stdio"`):

```json
{
  "servers": {
    "synapse-core": {
      "type": "stdio",
      "command": "/path/to/VESTIGE/.venv/bin/python",
      "args": [
        "-m",
        "synapse_core.interfaces.mcp_server",
        "--vault",
        "/path/to/Synapse-Memory-Vault",
        "--code-root",
        "/path/to/VESTIGE",
        "--caller-profile",
        "agent_assistant"
      ],
      "env": {
        "PYTHONPATH": "/path/to/VESTIGE"
      }
    }
  }
}
```

### Codex CLI

Add to `~/.codex/config.toml`:

```toml
[mcp_servers.synapse-core]
command = "/path/to/VESTIGE/.venv/bin/python"
args = [
  "-m",
  "synapse_core.interfaces.mcp_server",
  "--vault",
  "/path/to/Synapse-Memory-Vault",
  "--code-root",
  "/path/to/VESTIGE",
  "--caller-profile",
  "agent_assistant",
]

[mcp_servers.synapse-core.env]
PYTHONPATH = "/path/to/VESTIGE"
```

### Gemini CLI & Generic Stdio MCP Hosts

Add the `mcpServers` JSON block from [`examples/mcp_config.example.json`](../examples/mcp_config.example.json) into `~/.gemini/settings.json` (Gemini CLI) or your host's `mcp_config.json`, then restart/refresh the MCP connection.

*(Tip: Once installed via `pip install -e .`, you can also point `"command"` directly at `/path/to/VESTIGE/.venv/bin/synapse-mcp` with `args: ["--vault", "...", "--code-root", "...", "--caller-profile", "..."]`.)*

---

## 4. Exposed MCP Tools (8 Primitives)

| Tool | Purpose | Key Governance / ACL Notes |
| :--- | :--- | :--- |
| `memory_digest` | Token-budgeted session summary + passive `context_triggers` | Recommended first call at session start; enforces caller ACL and cognitive badges |
| `memory_recall` | 4-stage hybrid search (FTS5 + vector + 2-hop graph + ACT-R) | Excludes `vault_secret` and unauthorized/frozen capsules |
| `memory_retain` | Save a new memory node via `MemoryKernel` + Credential Firewall | Blocks plaintext secrets; `strict` capsules require `initial_status: "candidate"` for human review |
| `memory_feedback` | Record `access`/`adopt` (LTP boost) or `wrong` (immediate stop-loss) | `wrong` persists a `REJECT` event that survives `rebuild-index` |
| `memory_inspect_entity` | Inspect an entity sandbox's defaults, overrides, and standalone nodes | Scoped to caller's authorized capsules and privacy ceiling |
| `memory_doctor` | Read-only 6-point vault health diagnostics | Requires vault-wide `allowed_capsules: ["*"]` ACL |
| `memory_sleep_prepare` | Phase 1 of zero-API-key host-driven sleep consolidation | Gathers episodic/working candidates for host synthesis |
| `memory_sleep_commit` | Phase 2 commit of sleep consolidation proposals | Respects capsule Rigor & Core Self promotion gates |

---

## 5. Recommended Memory Rules for AI Hosts

Paste a concise rule block like the following into your AI tool's custom instructions / system prompt (e.g., `CLAUDE.md`, `.cursorrules`, or global instructions):

```markdown
When the `synapse-core` MCP server is connected:
1. Read first: At the start of a session or when discussing past projects, preferences, or rules, call `memory_digest` (preferred) or `memory_recall`. Respect cognitive badges (`[VERIFIED]`, `[OBSERVED]`, `[INFERRED]`, `[ACTIVE_CONTEXT_OVERRIDE]`, `[ENTITY_DEFAULT]`).
2. Write selectively: Call `memory_retain` only for durable preferences, finalized decisions, working rules, and high-value lessons learned. Never store small talk, temporary lookups, passwords, Bearer tokens, API keys, or private keys.
3. Respect governance: Use default governance parameters (never pass `source="human"` or `initial_status="active"` for `strict` capsules—submit as `initial_status="candidate"` for human approval).
4. Stop-loss on correction: When the user says a stored memory is wrong or outdated, immediately call `memory_feedback(feedback_type="wrong", ...)`.
5. Disclose writes: Briefly tell the user which capsule a new memory was saved to.
```

---

## 6. Troubleshooting

- **Server fails to start**: Run the exact command manually in a terminal to inspect `stderr` (for example `/path/to/VESTIGE/.venv/bin/python -m synapse_core.interfaces.mcp_server --help`).
- **`PathBoundaryViolationError`**: `<code_root>` and `<vault_root>` are identical or nested—move them to separate sibling directories.
- **`CallerAuthError` / unknown profile**: Verify `--caller-profile` matches a `profile_id` inside `<vault_root>/vault.yaml` and that `vault.yaml` stores only `token_sha256` digests (never plaintext tokens).
- **Config changes not taking effect**: Reload the MCP server in your AI client UI or fully restart the host application.
