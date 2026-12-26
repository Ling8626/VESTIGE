# Synapse-Core External Adapters Specification (`adapters/`)

外围 Adapter 目录用于承载**只读读取外部数据源、并严格经由 Synapse-Core 公开接口写入**的适配脚本与示例（符合 `docs/ARCHITECTURE_v2.1.md` §1.2 与 §4.2 边界原则）。

## 一、五条强制工程红线（Mandatory Adapter Boundaries）

1. **禁止触碰内部存储层（Public Interface Only）**
   - 任何 Adapter **严禁** `import synapse_core.storage`、`sqlite3`、`apsw`，亦严禁直接写入 `Memory-Vault/` 下的 Markdown、YAML、JSONL 或 `.synapse/index.db`。
   - 所有记忆写入必须经过公开入口：`MemoryOS` Python SDK、本地安全 REST API（`127.0.0.1` + Bearer Token）或绑定 `--caller-profile` 的标准 MCP Server。

2. **外部文件只读与路径卫生（Read-Only & Symlink Hygiene）**
   - 读取外部文件前必须拒绝符号链接（`is_symlink()` + `O_NOFOLLOW`）、非常规文件（FIFO/设备/目录）与超限大文件，防止目录穿越与资源耗尽。
   - 不得修改、覆盖或删除用户的外部原始数据文件。

3. **严格遵守最小权限与非人类身份（Least Privilege）**
   - Adapter 作为自动化导入程序，默认应以受限的非人类 `CallerProfile`（`is_human: false`、最小 `allowed_capsules`、无 `allow_secret_unlock`）运行。
   - 调用 `MemoryOS.retain()` 时强制使用 `source=WriteSource.AI_CONVERSATION`、`human_confirmed=False`，不得冒充人工审批写入 `Core Self` 或绕过 `Strict` 舱审批收件箱。

4. **严禁明文导入绝密数据与回显凭据（Credential & Secret Safety）**
   - 拒绝导入 `privacy_level == "vault_secret"` 的明文记录；绝密记忆必须经本机已解锁 `VaultCryptoSession` 通道加密落盘。
   - 捕获 `CredentialFirewallError` 或其他校验异常时，仅输出脱敏后的行号与规则类别，**严禁在日志或错误报告中回显原始密钥、API Key 或敏感正文**。
   - CLI 运行时禁止将 `caller_token` 通过命令行参数传递，应通过环境变量（如 `SYNAPSE_CALLER_TOKEN`）注入。

5. **幂等重跑（Deterministic Idempotency）**
   - 每条导入记录应基于行号与内容摘要生成确定性 ULID、默认时间戳与 `idempotency_key`，保证同一份外部文件重复导入时零重复节点、零污染账本。

## 二、参考实现：`generic_jsonl_importer.py`

### JSONL 输入格式（每行一个 JSON 对象）

```json
{"capsule_id": "cap_a", "zone": "factual", "scope": "capsule", "title": "客户交付规则", "content": "Nordic 长期默认采用 DDP 交付。", "privacy_level": "public"}
```

### Python SDK 调用方式

```python
from synapse_core.interfaces.sdk import MemoryOS
from adapters.generic_jsonl_importer import import_jsonl_via_sdk

sdk = MemoryOS.open("/path/to/vault", caller_token=token)
report = import_jsonl_via_sdk(sdk, "/path/to/external_notes.jsonl")
print(report)
```

### 命令行运行方式

```bash
export SYNAPSE_CALLER_TOKEN="<your_token>"
python -m adapters.generic_jsonl_importer --vault /path/to/vault --input /path/to/external_notes.jsonl
```
