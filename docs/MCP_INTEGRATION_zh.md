# 通过 MCP 接入各主流 AI 工具指南

[English](./MCP_INTEGRATION.md) | **简体中文**

**VESTIGE**（底层引擎 **Synapse-Core v2.1.2**）内置标准 **Model Context Protocol (MCP)** `stdio` 服务（`synapse-mcp` / `python -m synapse_core.interfaces.mcp_server`）。任何支持标准 MCP 的 AI 客户端——包括 **Claude Desktop、Claude Code、Cursor、Windsurf、VS Code (Copilot)、Codex CLI、Gemini CLI** 等——都可以**同时共享同一个本地记忆库**，并通过 `.synapse/vault.lock` 实现多宿主并发安全写入。

---

## 1. 接入前置准备

1. **在独立代码目录 `<code_root>` 安装 VESTIGE**（例如 `/path/to/VESTIGE`）：
   ```bash
   python3 -m venv .venv
   source .venv/bin/activate
   pip install -e .
   ```
2. **在物理隔离、非嵌套的 `<vault_root>` 准备好 `vault.yaml`**（权限 `chmod 600`），为每个 AI 工具配置最小权限的 `caller_profile`（模板见 [`examples/vault.yaml.example`](../examples/vault.yaml.example)）：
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
       token_sha256: "<64位十六进制SHA-256摘要>"
   ```
   > **多宿主最佳实践**：建议给不同 AI 客户端分配独立的 `profile_id`（例如 `agent_claude`、`agent_cursor`、`agent_codex`），既能按工具收窄可读写的记忆舱，也方便审计每条记忆的写入来源。
3. **接入前先做一次本地体检**：
   ```bash
   /path/to/VESTIGE/.venv/bin/synapse doctor --vault /path/to/Synapse-Memory-Vault --json
   ```

---

## 2. MCP 安全与同权机制

- **启动绑定身份**：`--caller-profile` 在服务端进程启动时从 `<vault_root>/vault.yaml` 永久绑定，AI 模型无法在对话参数中伪造或提权。
- **严格参数防火墙**：8 项 MCP 工具全部声明 `additionalProperties: false`，客户端传入 `allow_write`、`is_human`、`allow_frozen_read`、`source: "human"` 等越权字段会被直接拒绝。
- **绝密零暴露**：`vault_secret` 绝密记录无条件禁止通过 MCP 读写；明文密码、API Key、私钥会被凭据防火墙拦截。
- **多工具并发安全**：多个 AI 工具可同时连接同一记忆库，跨进程写入严格遵循 `VaultFileLock -> SQLite BEGIN IMMEDIATE` 顺序。

---

## 3. 各主流 AI 工具配置示例

> **重要提示**：大多数 MCP 宿主不会自动展开 `~` 或 `$HOME`，请务必填写**绝对路径**，将下面示例中的 `/path/to/VESTIGE` 与 `/path/to/Synapse-Memory-Vault` 替换为你的实际目录。

### Claude Desktop

打开 Claude Desktop 配置文件：
- **macOS**：`~/Library/Application Support/Claude/claude_desktop_config.json`
- **Linux**：`~/.config/Claude/claude_desktop_config.json`
- **Windows**：`%APPDATA%\Claude\claude_desktop_config.json`

写入：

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

保存后重启 Claude Desktop 即可看到 8 项记忆工具。

### Claude Code (CLI)

在终端一键注册（用户级全局生效）：

```bash
claude mcp add --scope user synapse-core \
  -e PYTHONPATH=/path/to/VESTIGE \
  -- /path/to/VESTIGE/.venv/bin/python \
  -m synapse_core.interfaces.mcp_server \
  --vault /path/to/Synapse-Memory-Vault \
  --code-root /path/to/VESTIGE \
  --caller-profile agent_assistant
```

也可将上述 `mcpServers` JSON 写入项目根目录的 `.mcp.json`。

### Cursor

写入全局配置 `~/.cursor/mcp.json`（或单项目 `.cursor/mcp.json`）：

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

在 **Cursor Settings → Tools & MCP** 中刷新启用即可。

### Windsurf

将相同的 `mcpServers` JSON 写入 `~/.codeium/windsurf/mcp_config.json`，随后在 MCP 面板点击 **Refresh** 刷新。

### VS Code (Copilot MCP)

在工作区创建 `.vscode/mcp.json`（注意 VS Code 使用 `"servers"` 键并声明 `"type": "stdio"`）：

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

写入 `~/.codex/config.toml`：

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

### Gemini CLI 及通用 stdio MCP 客户端

复制 [`examples/mcp_config.example.json`](../examples/mcp_config.example.json) 中的 `mcpServers` 配置写入 `~/.gemini/settings.json`（Gemini CLI）或对应客户端的 `mcp_config.json`，保存后重载 MCP 连接或重启客户端即可。

*（小贴士：执行 `pip install -e .` 后，也可以直接将 `"command"` 设为 `/path/to/VESTIGE/.venv/bin/synapse-mcp`，`args` 只需传 `["--vault", "...", "--code-root", "...", "--caller-profile", "..."]`。）*

---

## 4. 暴露的 8 项标准 MCP 工具一览

| 工具名 | 功能说明 | 治理与权限要点 |
| :--- | :--- | :--- |
| `memory_digest` | 按 Token 预算生成会话核心摘要与被动触发匹配 | 建议每次新对话优先调用；自动带认知标签与 ACL 过滤 |
| `memory_recall` | 四段式混合检索（FTS5 + 向量 + 2 跳强边 + ACT-R） | 自动排除绝密节点与未授权/封存记忆舱 |
| `memory_retain` | 经 `MemoryKernel` 与凭据防火墙写入新记忆 | 拦截明文密钥；`strict` 舱须以 `initial_status="candidate"` 入待审箱 |
| `memory_feedback` | 写入 `access`/`adopt`（强化 LTP）或 `wrong`（立即止损） | `wrong` 落盘 `REJECT` 事件，经 `rebuild-index` 持久生效 |
| `memory_inspect_entity` | 检视指定实体沙箱的默认规则、特例覆盖与独立节点 | 严格受限于当前身份授权舱与隐私上限 |
| `memory_doctor` | 只读六项白盒健康体检 | 需要全仓 `allowed_capsules: ["*"]` 权限 |
| `memory_sleep_prepare` | 慢通道睡眠整理阶段一（零内置 API Key） | 拉取待整理的短期/经历记忆供宿主模型归纳 |
| `memory_sleep_commit` | 慢通道睡眠整理阶段二提交 | 严格遵守 Rigor 门禁与 Core Self 晋升限制 |

---

## 5. 推荐配给 AI 工具的记忆使用规则

你可以把下面这段精简规则放进 AI 工具的全局指令（如 `CLAUDE.md`、`.cursorrules` 或客户端自定义规则），即可实现「自动查记忆 + 半自动记记忆 + 纠正立即止损」：

```markdown
当当前会话已加载 `synapse-core` MCP 工具时：
1. 自动查记忆：开新对话或涉及过往项目、偏好、规则时，主动调用 `memory_digest`（优先）或 `memory_recall` 检索背景，引用时尊重认知标签（`[VERIFIED]`、`[OBSERVED]`、`[INFERRED]`、`[ACTIVE_CONTEXT_OVERRIDE]`、`[ENTITY_DEFAULT]`）。
2. 克制记记忆：仅对明确值得长期留存的偏好、敲定结论、工作规则与踩坑经验调用 `memory_retain`；绝不记录日常寒暄、一次性查询，以及任何密码、Token、API Key 或私钥。
3. 遵守治理边界：使用默认治理参数，严禁传 `source="human"` 或对 `strict` 工作舱强传 `initial_status="active"`（工作规则以 `initial_status="candidate"` 提交待审箱等待人工确认）。
4. 错误即止损：用户指出某条过往记忆过时或错误时，立即调用 `memory_feedback(feedback_type="wrong", ...)` 退出召回。
5. 写入透明提示：每次成功写入后，用 1 句话告知用户已记入哪个记忆舱（或已入待审箱）。
```

---

## 6. 常见问题排查

- **客户端连不上 / 找不到工具**：先在终端手动运行 `/path/to/VESTIGE/.venv/bin/python -m synapse_core.interfaces.mcp_server --help` 确认 Python 路径与依赖正常。
- **报 `PathBoundaryViolationError`**：说明 `--code-root` 和 `--vault` 相同或互相嵌套，把代码目录和记忆库放到平级独立目录即可。
- **报 `CallerAuthError`**：核对 `--caller-profile` 是否与 `<vault_root>/vault.yaml` 中的 `profile_id` 一致，且 `vault.yaml` 仅保存了 `token_sha256` 哈希（不可写明文 Token）。
- **改完配置没生效**：在 AI 客户端里点击刷新/重载 MCP 服务，或彻底重启客户端应用。
