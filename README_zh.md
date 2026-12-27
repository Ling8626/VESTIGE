# VESTIGE（留痕）

> *What remains of who we were.*
> 基于 **Synapse-Core v2.1.2** 本地优先、模型无关的终身认知记忆内核构建。

[English](./README.md) | **简体中文**

[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Release](https://img.shields.io/badge/Release-v2.2.0-a78bfa.svg)](https://github.com/Ling8626/VESTIGE/releases/tag/v2.2.0)
[![Python](https://img.shields.io/badge/Python-3.12%2B-3776AB.svg)](./pyproject.toml)
[![Schema](https://img.shields.io/badge/Schema-v2.1.2-22c55e.svg)](./docs/ARCHITECTURE_v2.1.md)

---

## 为什么做 VESTIGE / Synapse-Core？

市面上多数 AI 记忆方案把个人知识锁死在云端专有向量库或黑盒数据库里——一旦换模型、停服或索引损坏，长期积累的记忆就会不可逆地流失。

**VESTIGE**（底层引擎 **Synapse-Core v2.1.2**）采用完全不同的架构哲学：

- **本地优先、模型无关**：不绑定任何大模型厂商，零强制云端 API Key。脱离任何 LLM，存储、不可变版本链、崩溃恢复、冲突治理、加密与词法/图检索仍可完整独立运行。
- **权威开放文件层 + 可重建派生层**：人类可读的 Markdown（YAML Frontmatter）、`capsule.yaml` 与追加式 `audit/{state_events,feedback}.jsonl` 是**唯一事实来源**；`<vault_root>/.synapse/` 下的 SQLite、FTS5、向量库（`vectors.db`）和事务日志均为可随时删除并通过 `synapse rebuild-index` 确定性重建的派生层。
- **六大认知区与三挡严谨度治理**：内置 `working` / `episodic` / `factual` / `preference` / `summary` / `procedural` 六大认知区与 `strict` / `balanced` / `fluid` 三挡 `Rigor`，支持 `Core Self` 晋升门禁、`Entity Sandbox` 实体隔离、槽位冲突路由、人工审批收件箱与追加式回滚。
- **不可变版本链与崩溃自愈**：永不原地覆盖历史节点（`supersedes` / `reverted_from`），全局严格遵循 `VaultFileLock -> SQLite BEGIN IMMEDIATE` 锁序，`TransactionalStore.open()` 启动自动崩溃恢复，并内置只读六项白盒体检工具 `Memory Doctor`。
- **纵深安全与接口同权**：`vault_secret` 采用逐记录 HKDF-SHA256 + AES-256-GCM 信封加密（严禁进入 FTS5、向量索引、HTTP 与 MCP）；内置凭据防火墙阻断明文密钥落盘；服务端 `CallerGuard` 在 **Python SDK**、**本地 REST API**、**Explorer API** 与 **MCP Server（8 项工具）** 间强制 100% 同权。
- **零外部 CDN 三维记忆星海与双向工作台（`v2.2.0`）**：纯本地 HTML/CSS/Vanilla JS + WebGL 2 程序化着色器实现——连接后默认进入可交互三维星海（程序化星云、环绕/自由飞行、UTC 创建时间滑块与密度直方图、`⌘K` 全局搜索、自动画质调节与 WebGL 丢失自动降级），并支持与双主题工作台（首页总览 + 冲突审核 + 六项体检、六区档案 + 版本时间线、二维关系图谱 + `+N 天` 只读 ACT-R 遗忘模拟）一键双向跳转——零外部 CDN、零 `.innerHTML`、零 `localStorage`。

---

## 架构简图

```mermaid
flowchart TB
    subgraph Interfaces["多端接入层 (CallerGuard 100% 同权)"]
        CLI["轻量化 CLI (synapse doctor / rebuild-index)"]
        SDK["Python Native SDK (MemoryOS)"]
        REST["本地回环 REST & Explorer API (127.0.0.1)"]
        MCP["标准 stdio MCP Server (8 项原语)"]
        UI["零 CDN 三维记忆星海与双向工作台 (WebGL 2 · 双主题)"]
    end

    subgraph Kernel["认知治理与检索内核"]
        MK["MemoryKernel (Rigor / 冲突路由 / 待审收件箱 / 回滚)"]
        HR["四段式混合检索 (FTS5 + sqlite-vec + 2 跳强边扩散 + ACT-R)"]
        DG["Context Digest 摘要与负反馈即时止损"]
        CL["慢通道整理 (睡眠协议 / 生涯升维 / 跨代向量重刷)"]
    end

    subgraph Storage["事务存储与加密层"]
        TS["TransactionalStore (VaultFileLock -> SQLite BEGIN IMMEDIATE)"]
        SR["SyncReconciler & CrashRecoveryEngine"]
        CR["VaultKeyManager (HKDF-SHA256 + AES-256-GCM)"]
    end

    subgraph Disk["物理非嵌套双目录"]
        AUTH["权威记忆仓 (<vault_root>: Markdown / YAML / JSONL / 加密载荷)"]
        DERIV["可重建派生层 (<vault_root>/.synapse: index.db / vectors.db / tx_journal.jsonl)"]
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

完整协议、状态机与数学公式定义请参阅 [`docs/ARCHITECTURE_v2.1.md`](./docs/ARCHITECTURE_v2.1.md)。

---

## 60 秒快速开始

> **物理分离红线**：代码仓 `<code_root>` 与记忆仓 `<vault_root>` 必须放在互相非嵌套的独立目录中（`VaultPathGuard.assert_code_vault_separated`）。

### 1. 安装（需要 Python 3.12+）

```bash
git clone https://github.com/Ling8626/VESTIGE.git
cd VESTIGE
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

*(macOS 用户也可以直接运行 `./install.command`。)*

### 2. 初始化独立记忆仓并生成 Token 哈希

```bash
export SYNAPSE_VAULT_PATH="$HOME/Synapse-Memory-Vault"
mkdir -p "$SYNAPSE_VAULT_PATH"/{core_self,capsules,review_inbox,backups,audit}
cp examples/vault.yaml.example "$SYNAPSE_VAULT_PATH/vault.yaml"
chmod 600 "$SYNAPSE_VAULT_PATH/vault.yaml"

# 本地生成高熵 Bearer Token 及其 SHA-256 哈希：
python3 -c 'import hashlib, secrets; t = secrets.token_urlsafe(32); print("TOKEN:", t); print("SHA256:", hashlib.sha256(t.encode()).hexdigest())'
```

将 `$SYNAPSE_VAULT_PATH/vault.yaml` 中的 `<REPLACE_WITH_64_HEX_SHA256_...>` 占位符替换为生成的 64 位十六进制 SHA-256 哈希（原始明文 Token 请自行妥善保存在密码管理器中，切勿落盘写入配置）。

### 3. 重建派生索引并执行六项体检

```bash
synapse rebuild-index --vault "$SYNAPSE_VAULT_PATH" --json
synapse doctor --vault "$SYNAPSE_VAULT_PATH" --json
```

### 4. 启动本地白盒 Web Explorer（严格仅绑定 `127.0.0.1`）

终端 1 — 启动 Explorer API（`127.0.0.1:8765`）：

```bash
synapse-explorer \
  --vault "$SYNAPSE_VAULT_PATH" \
  --host 127.0.0.1 \
  --port 8765 \
  --allowed-origin http://127.0.0.1:8766
```

终端 2 — 启动静态页面服务（`127.0.0.1:8766`）：

```bash
python3 -m http.server 8766 --bind 127.0.0.1 --directory web_explorer
```

浏览器打开 `http://127.0.0.1:8766/`，输入 `owner_human` 会话 Token（仅存内存）点击「连接」即可进入三维记忆星海，并可随时切入工作台。

### 5. 通过 MCP 接入各主流 AI 工具（Claude / Cursor / Windsurf / VS Code / Codex / Gemini）

VESTIGE 内置标准 `stdio` MCP 服务（`synapse-mcp` / `python -m synapse_core.interfaces.mcp_server`），支持多个 AI 工具以独立最小权限并发共享同一个本地记忆库：

| AI 工具 / 客户端 | 配置文件或命令 | 格式 |
| :--- | :--- | :--- |
| **Claude Desktop** | `claude_desktop_config.json` | `mcpServers` JSON |
| **Claude Code** | `claude mcp add --scope user synapse-core ...` 或 `.mcp.json` | CLI / `mcpServers` JSON |
| **Cursor** | `~/.cursor/mcp.json` 或 `.cursor/mcp.json` | `mcpServers` JSON |
| **Windsurf** | `~/.codeium/windsurf/mcp_config.json` | `mcpServers` JSON |
| **VS Code (Copilot)** | `.vscode/mcp.json` | `servers`（`type: "stdio"`）JSON |
| **Codex CLI** | `~/.codex/config.toml` | `[mcp_servers.synapse-core]` TOML |
| **Gemini CLI / 通用客户端** | `~/.gemini/settings.json` / `mcp_config.json` | `mcpServers` JSON |

复制 [`examples/mcp_config.example.json`](./examples/mcp_config.example.json)，将 `/path/to/VESTIGE` 与 `/path/to/Synapse-Memory-Vault` 替换为本机绝对路径，并用 `--caller-profile` 绑定 `vault.yaml` 中配置的最小权限身份。

- **暴露的 8 项标准 MCP 工具**：`memory_digest`、`memory_retain`、`memory_recall`、`memory_feedback`、`memory_inspect_entity`、`memory_doctor`、`memory_sleep_prepare`、`memory_sleep_commit`。
- **完整分工具接入教程（含可直接复制的配置、多宿主权限隔离、推荐记忆规则与排错）**：详见 **[`docs/MCP_INTEGRATION_zh.md`](./docs/MCP_INTEGRATION_zh.md)**（[English](./docs/MCP_INTEGRATION.md)）。

---

## 实测性能与评测基线

以下全部指标均由 `tests/eval_suite/` 自动化评测套件在 **Apple M1 Pro（10 核 / 16 GiB RAM，macOS，`onnxruntime CPUExecutionProvider`）** 真实硬件上实测获得：

| 评测项 / 关口 | 评测范围与条件 | 实测结果 |
| :--- | :--- | :--- |
| **Eval-1 ~ Eval-4b** | 确定性重建、22 项故障注入崩溃恢复、144 项治理/ACL/加密门禁、MCP/REST/SDK 同权攻防 | **100% PASS**（`0` 越权、`0` 密文泄露） |
| **万级规模压测（`N = 10,000`）** | 5 记忆舱 10,000 份真实 Markdown 节点（`test_scale_perf.py`） | `rebuild-index` ~23.5–26.5 s；`doctor` ~16–18.5 s（`0` 错误）；FTS5 词法 P95 `< 3 ms`；1～2 跳星图 P95 `~5 ms`；峰值 RSS ~124–144 MiB |
| **Eval-6 混合检索（`bge-m3-onnx-int8-v1`）** | 252 隔离节点、88 正/44 负/19 近似型号查询，1024 维 int8 ONNX（~542 MiB，**默认推荐模型**） | 锁定 `FPR_neg = 0.0000`、`near_model_hybrid_fpr = 0.0000`；原始排序 `Recall@5 = 0.9432`、中英跨语种 `1.0000 (18/18)`；混合 P95 **`34.86 ms`** |
| **Eval-6 混合检索（`multilingual-e5-small-onnx-int8-v1`）** | 同隔离语料，384 维 int8 ONNX（~113 MiB，低内存热切换备选） | 原始排序 `Recall@5 = 0.7727`；混合 P95 **`18.56 ms`** |
| **三维 WebGL 2 记忆星海（`v2.2.0`）** | 无头 Chrome + ANGLE Metal，`0`～`10,000` 颗记忆星辰，`1440 × 900` 自动画质 | 持续约 `60 FPS`（帧间隔 P95 `17.0–18.4 ms`），万条库首入星海 `0.23 s` / 全量 8,580 条分页读完 `7.08 s`，销毁后跟踪 WebGL 对象归零 |
| **多宿主并发与跨代向量重刷** | `spawn` 多进程并发写入 + `384d <-> 1024d` 无损重刷（`test_multi_agent_and_migration.py`） | `0` 死锁、`0` SIGBUS、**全部权威文件 SHA-256 100% 零变动** |

*说明：Git 仓库不包含大模型 ONNX 权重文件。如需启用本地神经向量召回，请将量化 ONNX 模型置于 `~/.cache/synapse_models/<model_gen_id>/`；未下载向量模型时，FTS5 词法检索、图扩散、治理、加密与 Web Explorer 仍可开箱即用。*

---

## 安全模型声明

- 所有本地 HTTP 接口严格绑定 `127.0.0.1`，启用 `Host` 回环白名单、显式 CORS 白名单（禁用 `*`）与全路由 Bearer Token 鉴权。
- `vault_secret` 绝密载荷采用逐记录 HKDF-SHA256 + AES-256-GCM 加密，永不进入 FTS5、向量索引、HTTP 与 MCP 通道。
- `MemoryOS`（Python 同进程 SDK）在同解释器内通过服务端能力令牌强制同权治理；接入不可信第三方宿主时，请使用进程隔离的 MCP Server 或本地回环 REST API。

安全规范与漏洞反馈方式详见 [`SECURITY.md`](./SECURITY.md)，贡献指南详见 [`CONTRIBUTING.md`](./CONTRIBUTING.md)。

---

## 开源协议

Copyright 2026 ALing。本项目采用 **Apache License 2.0** 协议开源，全文见 [`LICENSE`](./LICENSE)。
