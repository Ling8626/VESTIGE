# Synapse-Core v2.1.2 架构与数据契约规范（封版前最终修订）

> **四套独立版本编号语义（严禁混用）**：
> - `architecture_version`: **`v2.1.2`**（本架构规范版本）
> - `schema_version`: **`"2.1.2"`**（权威文件数据结构契约版本；因 M-01 引入 `msg_salt`、M-02 引入 `event_id`/`prev_event_hash` 同步升级）
> - `dataset_version`: **`"1.0.0"`**（合成评测数据集内容版本，与架构/数据结构版本解耦）
> - `CHANGELOG` 迭代号：**`[0.0.4]`**（工程文档与代码变更流水号；架构保持 `v2.1.2` 不升级）
>
> **核心原则**：大模型与宿主 Agent 只是每半年迭代的流水算力 CPU，Synapse-Core 是长期保存的认知治理内核。**任何尚未实测的功能均标注为 `[待验证]`；任何未通过测试的安全承诺不得写进产品能力说明；设计层风险审查结论严禁表述为已运行代码测试结果。**

---

## 1. 三层演进边界、六层架构与权威数据源定义

### 1.1 三层演进边界
1. **不可变认知宪章层（10～20 年不变）**：`Core Self + Memory Capsules + Entity Sandboxes` 拓扑、六大认知区、三挡 `Rigor` 严谨度协议、不可变追加版本模型、长期默认态与单次特例分离、结构化证据血统、隐私安全分级与开放权威数据源层。
2. **可替换引擎实现层（随技术平滑升级）**：SQLite WAL / FTS5 / `sqlite-vec`、本地离线 ONNX 多语种向量模型（保留量化 `BGE-M3` 约 550MB 与轻量多语种约 120MB 双模型热切换接口，通过 `model_gen_id` 重刷索引；**默认选型延后至 Task 4.6 本机实测拍板 [D-4 · 待验证]**）、Python SDK / MCP Server / Web Explorer。
3. **未来贾维斯扩展层（契约先行，实现延后）**：`modalities` 全模态资产信封、`context_triggers` 契约与外围感知 `Adapters`。明确拆分：**被动会话开场匹配（Phase 4.3 `Context Digest` 启用）** 与 **主动事件流推送及冷却频控（Phase 6.4 纯逻辑模拟，未来常驻感知启用）**。

### 1.2 六层逻辑架构与显式应用服务分层
* **L1 Persistent Memory Substrate（权威数据源与可再生派生底座）**
* **L2 Retrieval & Activation（检索与独立 `Memory Evaluation` 评测层）**
* **L3 Cognitive Governance（零行业耦合认知治理内核）**
* **L4 Ingestion & Distillation（写入事务、崩溃恢复、睡眠整理与生涯升维层）**
* **L5 Interaction & Delivery（SDK、MCP Server、本地安全 REST API、三合一白盒 Explorer）**
* **L6 Pluggable Adapters（外围可插拔适配器）**

**显式三层应用服务组合架构（放弃通用动态 Hook 机制，防安全执行顺序失控）**：
1. **`StorageRepository`（Phase 1 纯底层仓库）**：单文件原子写/读 `.md`、追加 `.jsonl`、SQLite CRUD、FTS5 与 `rebuild-index`，不含业务策略逻辑。
2. **`TransactionalStore`（Phase 2 事务组合包装）**：显式包装 `StorageRepository`，固定执行 `vault.lock -> 幂等检查 -> tx_journal -> 原子落盘 -> 索引提交 -> 崩溃恢复`。
3. **`MemoryKernel`（Phase 3 显式固定顺序管线）**：
   * 固定写管线：`CallerGuard -> CredentialFirewall -> RigorConflictRouter -> CryptoEnvelope -> TransactionalStore -> EmbedQueue`；
   * 固定读管线：`CallerGuard(硬过滤条件) -> RetrievalEngine -> CryptoEnvelope(仅解锁态解密) -> EvidenceFormatter(认知标签)`。

### 1.3 `Authoritative Source-of-Truth Layer`（权威数据源三层分类 · R-04）
不再以单一“Markdown 账本”笼统概括，权威与派生层严格三分：
1. **可读权威数据（Human-Readable Authoritative Data）**：
   * `Memory-Vault/vault.yaml`（仓级配置与 `Caller Profile` 策略，不含明文主密钥）；
   * `Memory-Vault/capsules/<id>/capsule.yaml`（记忆舱 `rigor_profile`、`capsule_status`、`frozen_at` 权威源）；
   * `Memory-Vault/core_self/**/*.md` 与 `Memory-Vault/capsules/<id>/**/*.md`（非密文记忆节点正文、不可变元数据、出边 `relations[]` 与单向 `supersedes`）；
   * `Memory-Vault/audit/state_events.jsonl`（追加式状态转换日志：`APPROVE` / `REJECT` / `ARCHIVE` / `RESOLVE_CONFLICT`）；
   * `Memory-Vault/audit/feedback.jsonl`（追加式访问强化 LTP 与负反馈日志，避免查询高频改写 `.md` 污染 Git）；
   * `Memory-Vault/review_inbox/*.yaml`（待人工裁决的冲突与候选审批单）。
2. **加密权威数据（Encrypted Authoritative Data）**：
   * `Memory-Vault/vault_keys.json`（DEK 信封封装元数据与各 `dek_id` 状态 `active | decrypt_only | retired`、派生计数审计记录）；
   * `vault_secret` 节点的加密信封 `.md` 文件（明文信封头 + AES-256-GCM 密文载荷）；
   * `vault_secret` 对应的加密附件文件。
3. **派生数据（Disposable Derived Data，集中存于 `.synapse/`）**：
   * `.synapse/index.db`（SQLite 元数据、派生 `effective_status` / `superseded_by` / `ever_activated`、四类强边表、`FTS5`、`sqlite-vec`、`sync_manifest`、`embedding_jobs`、`write_journal`）；
   * `.synapse/tx_journal.jsonl`（短期崩溃恢复预写日志）、`.synapse/vault.lock`（跨进程锁）、`.synapse/models/`（本地模型缓存）。

**锁定态与解锁态重建契约（勘误 2）**：
* **锁定态重建（无需解密任何 `vault_secret` 密文）**：删掉 `.synapse/` 后执行 `rebuild-index`，必须 100% 独立完成：① 密文信封完整性校验（结构、`ciphertext_sha256`、GCM 格式校验）、② 全量权威文件 SHA256 对账、③ `vault_secret` 不透明存根重建（仅依赖最小暴露明文白名单与 `public_alias`，所有已加密元数据在派生表置 `NULL`）、④ 全部非密文节点与非密文关系边重建、⑤ `capsule.yaml` 与 `audit/*.jsonl` 重放。
* **解锁态重建（仅在授权解锁会话内）**：`vault_secret` 加密载荷内部的关系语义边与密文内容，**只能在授权解锁后重建于受控解锁上下文**；**严禁为满足锁定态重建要求而在明文层或常规 SQLite 边表中泄漏任何密文关系明文**。

---

## 2. 空间拓扑、合法组合矩阵与不可变版本模型

### 2.1 三级空间隔离与封存策略（锁定 D-1、D-2）
1. **`Core Self`（终身自我层）**：跨职业通用偏好、价值观与抽象元能力。AI 归纳严禁直接生效，统一以 `(effective_status='candidate', trust_tier='observed'|'inferred')` 入库，仅人工确认 `APPROVE` 后晋升为 `(effective_status='active', trust_tier='verified')`。
2. **`Memory Capsules`（可热插拔记忆舱）**：
   * **原地逻辑封存（D-2 方案 1）**：所有记忆舱统一存于 `capsules/<capsule_id>/`，封存时不物理搬迁目录（避免破坏路径引用与 Git 历史），100% 由 `capsule.yaml`（`capsule_status: active | distilling | frozen`）与 SQLite 内核硬过滤控制；
   * `distilling` 为**只读准备态**（禁止新写入，支持取消回退至 `active` 或完成转入 `frozen`）；
   * `frozen` 为**内核级检索屏蔽态**：常规摘要、BM25、向量与图扩散 100% 排除 `frozen` 舱；仅当通过三重门禁时才允许穿透并返回 `[FROZEN_HISTORICAL]`。
3. **`Entity Sandboxes`（通用实体沙箱）**：采用 `<type>:<slug>` 标识，在 `strict` 舱中严禁跨独立实体自动扩散建边。

### 2.2 六大认知区（`zone`）与三挡严谨度协议（`Rigor Profiles`）
* 六大认知区：`working`（短期草稿，TTL 归档）、`episodic`（时空事件流水，衰减仅降权不删文件）、`factual`（客观事实，默认 `immune=true`）、`preference`（长期偏好，默认 `immune=true`）、`summary`（阶段概括，默认 `immune=true`）、`procedural`（可执行 SOP，默认 `immune=true`）。
* 三挡严谨度策略：
  * `strict`（零容错账本挡）：默认槽位仅人工确认可覆盖（AI 变更进 `review_inbox`）；`procedural` 睡眠产出强制 `candidate` 待人工批准；`factual`/`procedural` 强制非空 `provenance`；严禁跨实体沙箱扩散；经历仅微降泛搜分、审计 100% 保留。
  * `balanced`（项目推进挡）：高置信变更覆盖并留通知，模糊冲突进待审池；睡眠 `procedural` 默认 `candidate`；同舱自由关联、跨舱需授权。
  * `fluid`（灵感生活挡）：按最新上下文自动演进；琐碎经历按 ACT-R 幂律自然降权淡出（不删文件）；允许跨 `fluid` 舱自由联想。

### 2.3 不可变追加版本模型、运行边界与状态转换（D-1、R-03、M-02）
1. **不可变权威节点（D-1 方案 1）**：历史版本 `.md` 一经提交即不可变，**不再回写修改旧文件**；唯一权威版本指针为新建节点中的单向 `supersedes`（回滚到历史版 `v1` 时新建不可变追加节点 `v4`，记录 `supersedes: v3`、`reverted_from: v1`，消除版本环路）。
2. **派生状态与反向边**：`superseded_by` 与 `effective_status` 100% 由 SQLite 依据不可变 `.md`、`supersedes` 与 `audit/state_events.jsonl` 确定性推导。
3. **单调激活标志 `ever_activated`（0/1）强制机制**：
   * 当节点 `initial_status == 'active'`，或 `audit/state_events.jsonl` 中存在针对该节点的合法 `APPROVE` 事件时，`ever_activated = 1`；否则（纯 `candidate`、`candidate -> rejected`、`candidate -> archived`）`ever_activated = 0`。
   * **`ever_activated` 单调递增不可逆（职责严格分层 · P-02）**：
     * **① 唯一事实来源（权威层）**：由不可变 `.md` 文件（`initial_status == 'active'`）与追加式 `audit/state_events.jsonl` 中的合法历史 `APPROVE` 事件确定性派生（`rebuild-index` 严格重放历史事件，永不清零，`[待 Task 1.5 (test_versioning_immutable.py) 实测]`）；
     * **② 防误写护栏（派生数据库层）**：SQLite `BEFORE UPDATE` 触发器强制拒绝 `OLD.ever_activated = 1 AND NEW.ever_activated = 0`（`RAISE(ABORT, ...)`，`[待 Task 1.4 (test_sqlite_store.py) 实测]`）。明确该触发器**仅为数据库层防误写护栏，不承担历史真相职责**（单纯 `BEFORE UPDATE` 无法防御数据库层 `DELETE + INSERT` 绕过，历史真相始终由权威层不可变事件守住）。
4. **完整状态转换与严格取代规则**：
   * 合法转换边：`candidate -> active`（人工 `APPROVE`，`ever_activated: 0->1`）、`candidate -> rejected`（`ever_activated=0`）、`candidate -> archived`（超时/清理归档，`ever_activated=0`，绝不触发 supersession）；`active -> superseded`（派生）、`active -> rejected`（负反馈作废，`ever_activated=1`）、`active -> archived`（归档，`ever_activated=1`）；`superseded`/`archived`/`rejected` 均为单节点不可逆终态。
   * `candidate` 节点与从未激活的 `rejected`/`archived` 节点（`ever_activated = 0`）**绝不产生正式 supersession 效果**，也不占据正式后继唯一位；
   * **仅当存在节点 Y 满足 `Y.supersedes == X.id` 且 `Y.ever_activated == 1`** 时，节点 X 推导为 `superseded`；已生效节点 Y 后续被 `archived`/`rejected` 时，**不自动复活旧版 X**；
   * **状态优先级**：显式终态（`rejected` / `archived`） > 派生 `superseded` > `active` > `candidate`。
5. **运行边界声明（单写入者模式 + 跨设备分叉防御）**：
   * **正式支持边界（v2.1.2）**：**单机单写入者模式（Single-Writer Mode）**，本机所有状态变更必须经 `.synapse/vault.lock` 串行化并追加 `audit/state_events.jsonl`；
   * **SQLite 投影追平铁律（区分“已处理事件”与“已生效事件” · P-02）**：写前预检不得把可能滞后的 SQLite 当成唯一权威；`projection_meta` 至少记录 **`(last_processed_event_id, last_processed_event_hash)`** 作为已确定性处理游标（并与最近生效事件位点 `last_applied_event_id` 明确区分，避免冲突隔离事件虽不生效却导致重放反复停滞）；持锁后必须先核验处理游标的 ID 与事件行 SHA256 哈希均已追平 `audit/state_events.jsonl` 末尾（若滞后先在锁内增量重放），再执行唯一性预检；
   * **跨设备 Git 合并分叉防呆与后继隔离传染（P-02）**：`audit/state_events.jsonl` 每条事件携带唯一 `event_id`（ULID）、`prev_event_hash` 与 `expected_predecessor_id`；若因离线多设备 Git 合并导致同一前驱 `V1` 出现两条彼此无因果先后的并发 `APPROVE(V2a)` 与 `APPROVE(V2b)`，重放引擎**绝不按 JSONL 文件排列顺序自动选赢家，也绝不改写原始事件行**，而是将两条分叉激活同时标为派生状态 `conflict_quarantined`（保持 `V1` 不被静默替换，推进 `last_processed_event_*` 游标，写入 `review_inbox/` 并由 `Memory Doctor` 报出阻断告警交人工裁决）；
   * **分叉后继隔离传播规则（确定性铁律）**：凡目标节点或因果血缘（`supersedes` 链或 `prev_event_hash` 因果前驱）依赖于任一 `conflict_quarantined` 分支的任意后续节点与事件（`UPDATE`/`APPROVE`/`REJECT`/`ARCHIVE` 等），重放时**默认自动继承 `conflict_quarantined` 派生状态，严禁参与任何 `active`/`superseded` 有效状态投影**，且保留原始事件行不可变；**只有当人工追加显式 `RESOLVE_CONFLICT` 裁决事件明确引用冲突分支并重新建立唯一合法谱系后，相关合法分支才允许恢复有效投影**（`[待 Task 1.5 (test_versioning_immutable.py) 实测]`）。

### 2.4 Scope、槽位与生命周期完整合法组合映射表（R-05）

**表 A：空间与槽位结构合法组合（单行结构不变量）**

| `scope` | `capsule_id` 约束 | `entity_ref` 约束 | 允许的 `binding_scope` | `slot_key` / `context_id` 约束 |
| :--- | :--- | :--- | :--- | :--- |
| `core_self` | `== 'core_self'` | 必须 `IS NULL` | `entity_default`、`standalone`（**禁止 `context_override`**） | `entity_default`: `slot_key` 非空且 `context_id IS NULL`；`standalone`: 皆 `NULL` |
| `capsule` | `!= 'core_self'` | 必须 `IS NULL` | `entity_default`、`context_override`、`standalone` | `override`: `slot_key` 非空且 `context_id` 非空；`default`: `slot_key` 非空且 `context_id IS NULL`；`standalone`: 皆 `NULL` |
| `entity_sandbox` | `!= 'core_self'` | 必须 `IS NOT NULL`（`<type>:<slug>`） | `entity_default`、`context_override`、`standalone` | 同上 |

**表 B：生命周期与可信度合法组合（按空间与 Rigor 策略）**
* **全局禁止组合**：`(effective_status='candidate', trust_tier='verified')`（逻辑矛盾）；`initial_status` 取 `superseded / archived / rejected`（新建节点仅允许 `candidate` 或 `active`）。
* **`Core Self`**：仅允许 `(candidate, observed|inferred)`、`(active, verified)` 及终态 `(superseded|archived|rejected, 任意)`；**禁止 `(active, inferred|observed)`**。
* **`Strict` Capsule**：`procedural` 与 `entity_default` 正式生效仅允许 `(active, verified)`；`episodic`/`working` 允许 `(active, observed)`；`standalone summary` 允许 `(candidate, inferred)` 或带 `[INFERRED]` 标注的 `(active, inferred)`（不参与槽位覆盖）。
* **`Balanced` / `Fluid` Capsule**：常规记忆允许 `(active, verified|observed|inferred)`；`Balanced` 睡眠生成 `procedural` 默认 `(candidate, inferred)`。

**校验边界切分**：单行结构不变量（表 A 与 `candidate != verified`）写入 Pydantic 与 SQLite CHECK（对 `privacy_level = 'vault_secret'` 锁定态不透明存根豁免已加密字段非空校验；**所有 SQL DDL 标为 `[待在 Task 1.4 (test_sqlite_store.py) 以实际 SQLite 3.50.4 文件库单测验证]`**）；跨表策略约束（依赖 `capsules.rigor_profile` 的表 B 规则）由 Kernel 层 Python 校验并在 Task 3.1/3.2 实测锁死。

---

## 3. 核心数据契约与 SQLite 派生约束

### 3.1 `MemoryNode` 标准契约（`schema_version: "2.1.2"`）
* **基础标识**：`id` (ULID)、`schema_version` (`"2.1.2"`)、`capsule_id`、`zone`、`scope`、`entity_ref` (`<type>:<slug>` 或 `null`)。
* **状态与不可变版本字段**：`binding_scope` (`entity_default | context_override | standalone`)、`slot_key`、`context_id`、`initial_status` (`candidate | active`)、`supersedes`、`reverted_from`（仅追加回滚时指向被恢复历史 ID）。
* **强边权威持久化（`relations`）**：`relations: [{ type: "BELONGS_TO"|"DERIVED_FROM"|"CAUSED_BY", target_id, weight }]`（`SUPERSEDED_BY` 由 `supersedes` 确定性派生，确保删库重建 100% 恢复非密文四类强边）。
* **免疫与可信度**：`immune` (bool)、`trust_tier` (`verified | observed | inferred`)。
* **结构化证据血统（`provenance`）**：`{ source_type, source_id, locator, content_hash, captured_at, verified_by }`。
* **时间与迁移契约**：所有存储时间戳强制 **UTC ISO-8601 (`Z`)**；读取器实行宽容解析 + `schema_version` 向前迁移链（保留未知扩展字段不丢弃）。
* **隐私分级**：`privacy_level` (`public | personal | vault_secret`)；可选 `public_alias`（`vault_secret` 默认 `"[LOCKED SECRET]"`）。
* **贾维斯预留槽**：`modalities`、`context_triggers`（含 `intents, keywords, priority, cooldown_sec, quiet_hours, max_daily_fires`）。

### 3.2 SQLite 派生表与正交唯一索引（`.synapse/index.db`，`[DDL 均待在 Task 1.4 (test_sqlite_store.py) 实测验证]`）
* 启用 `PRAGMA journal_mode = WAL;`、`PRAGMA busy_timeout = 5000;`、`PRAGMA foreign_keys = ON;`、`PRAGMA secure_delete = ON;` 及 `PRAGMA user_version`（结构版本变更自动触发 `rebuild-index`）。
* **废弃魔术哨兵索引，改用 5 个正交部分唯一索引**：
  ```sql
  -- 1. 有实体唯一 active 默认槽位
  CREATE UNIQUE INDEX idx_unique_active_entity_default
  ON memory_nodes (capsule_id, entity_ref, slot_key)
  WHERE binding_scope = 'entity_default' AND entity_ref IS NOT NULL AND effective_status = 'active';

  -- 2. 无实体（舱级 / Core Self 级）唯一 active 默认槽位
  CREATE UNIQUE INDEX idx_unique_active_capsule_default
  ON memory_nodes (capsule_id, slot_key)
  WHERE binding_scope = 'entity_default' AND entity_ref IS NULL AND effective_status = 'active';

  -- 3. 有实体唯一 active 上下文特例槽位
  CREATE UNIQUE INDEX idx_unique_active_entity_override
  ON memory_nodes (capsule_id, entity_ref, context_id, slot_key)
  WHERE binding_scope = 'context_override' AND entity_ref IS NOT NULL AND effective_status = 'active';

  -- 4. 无实体唯一 active 上下文特例槽位
  CREATE UNIQUE INDEX idx_unique_active_capsule_override
  ON memory_nodes (capsule_id, context_id, slot_key)
  WHERE binding_scope = 'context_override' AND entity_ref IS NULL AND effective_status = 'active';

  -- 5. 正式后继唯一性约束（依据单调 ever_activated=1，配合 BEFORE UPDATE 触发器禁止 1->0 · 勘误 1 & M-02）
  CREATE UNIQUE INDEX idx_unique_effective_successor
  ON memory_nodes (supersedes)
  WHERE supersedes IS NOT NULL AND ever_activated = 1;
  ```
* **防误写触发器与单行 CHECK 约束（`[均待 Task 1.4 (test_sqlite_store.py) 实测验证]`）**：
  * `BEFORE UPDATE` 触发器强制禁止 `OLD.ever_activated = 1 AND NEW.ever_activated = 0`（明确仅作数据库层防误写护栏，不承担历史真相职责）；
  * 单行 CHECK 对非密文节点（`privacy_level != 'vault_secret'`）完整覆盖表 A 映射、`entity_default`/`context_override`/`standalone` 与 `slot_key`/`context_id` 约束、禁止空字符串与纯空白、`<type>:<slug>` 校验、以及 `NOT (effective_status = 'candidate' AND trust_tier = 'verified')`；对 `privacy_level = 'vault_secret'` 锁定态不透明存根显式豁免已加密元数据列（`zone`/`scope`/`trust_tier`/`supersedes`/`reverted_from`/`created_at` 等为 `NULL`）的非空约束。
* **派生核心表**：`memory_nodes`、`memory_edges`（4 类枚举）、`capsules`、`write_journal`、`sync_manifest`、`embedding_jobs`、投影位点表 `projection_meta`（至少记录 `last_processed_event_id` 与 `last_processed_event_hash`，并与最近生效事件位点 `last_applied_event_id` 明确区分）、以及 `FTS5` 虚拟表（三列：`fts_model_exact`、`fts_title_tokens`、`fts_body_tokens`）。

---

## 4. 持久化、安全加密与混合检索规则

### 4.1 跨进程锁与 7 步持久化恢复协议（R-06、勘误 3、M-02）
* 常规版本覆盖与回滚仅写入单个不可变 `.md` 文件，状态变更仅追加 `audit/state_events.jsonl`（携带 `event_id`、`prev_event_hash`、`expected_predecessor_id`）；所有写操作统一持有跨进程互斥锁 `.synapse/vault.lock`（`fcntl.flock`），并在锁内先确认 `projection_meta` 的 `(last_processed_event_id, last_processed_event_hash)` 已追平 `audit/state_events.jsonl` 末尾后方可执行唯一性预检。
* **首次创建 `tx_journal.jsonl` 或 `audit/state_events.jsonl` 时必须对其父目录执行 `fsync`** 固化目录项；每条事务状态记录写入后均须执行 `flush + fsync`（macOS 优先尝试 `F_FULLFSYNC`，不支持时降级 `fsync`）：
  1. 校验 `idempotency_key`（已 `COMMITTED` 直接幂等返回），向 `tx_journal.jsonl` 写入 `PENDING`（含 `tx_id`）并 `flush + fsync`；
  2. 写入同目录 `.tmp` 临时文件（`vault_secret` 强制权限 `0600` 且仅写密文），执行 `flush` 与 `F_FULLFSYNC`/`fsync`（对 `state_events.jsonl` 场景则为受控追加并 `flush + F_FULLFSYNC`/`fsync`）；
  3. 对节点文件执行 `os.replace(tmp, target_file)` 原子替换目标文件；
  4. `fsync` 目标文件父目录（固化目录项元数据）；
  5. 向 `tx_journal.jsonl` 追加 `FILE_COMMITTED` 并 `flush + fsync`；
  6. 在**单个 SQLite 事务**中更新派生索引（**当新节点或 `APPROVE` 取代同槽位前驱 `V1` 时，事务内必须先将 `V1` 降级为 `superseded`，再将新版置为 `active` + `ever_activated=1`**，避免事务内触发活动槽位唯一索引假冲突）、更新 `projection_meta`/`sync_manifest` 与 `write_journal=COMMITTED` 并提交；
  7. 向 `tx_journal.jsonl` 追加 `COMMITTED` 并 `flush + fsync`。
* **崩溃恢复与幂等重放**：启动时按 `tx_id` 扫描未结单记录（含“SQLite 已提交但 `tx_journal` 未写 `COMMITTED`”与“事件已落盘但 SQLite 未提交”场景）做幂等核对补齐；重复重放同一 `event_id` 严格幂等无副作用。**注：macOS APFS 上 `F_FULLFSYNC` 与父目录 `fsync` 的真实行为与耗时标记为 `[待验证]`（Task 1.3 / 2.2 实测）。**

### 4.2 Per-Record HKDF + AES-GCM 最小暴露加密边界、擦除诚实声明与 `CallerGuard`（R-07、D-3、M-01、P-01）
1. **AAD 认证范围与最小暴露封闭白名单（Deny-by-Default · P-01）**：
   * 明确 **AAD 仅提供认证完整性与防换包绑定，不提供任何保密性**；被列入明文白名单绝不意味着该字段天然无敏，必须严格遵循**最小暴露原则**，锁定态仅呈现不透明存根；
   * **`vault_secret` 封闭明文白名单（仅以下字段允许留在明文信封头，且全部纳入 AES-GCM AAD 认证边界）**：
     * `id`：仅允许不含任何业务语义的随机标识（ULID）；
     * `schema_version`：数据结构契约版本；
     * `privacy_level`：固定 `"vault_secret"`；
     * `capsule_id`：**仅允许不暴露舱名称及业务含义的不透明标识**（如随机/无语义 `cap_<opaque_id>`）；若舱标识含业务语义，明文头严禁保留该语义名（须改以不透明归属代号路由或整体加密）；
     * `public_alias`：可选，默认固定为 `"[LOCKED SECRET]"`；自定义非默认别名**必须属于用户显式声明主动公开的信息**；
     * `crypto` 协议头：`protocol_version`、`alg`（`"HKDF-SHA256+AES-256-GCM"`）、`dek_id`、`msg_salt_b64`、`nonce_b64`（按加密协议必需保留并全量纳入 AAD）。
   * **默认强制进入 AES-256-GCM 密文载荷（零 FTS5 / 向量索引，默认拒绝明文）**：
     * 核心语义与关系：`title`、`content`、`entity_ref`、`slot_key`、`context_id`、`provenance`、`context_triggers`、`modalities`（附件本身加密）及敏感 `relations`；
     * 敏感元属性（默认加密）：`zone`、`supersedes`、`reverted_from`（默认加密或在明文层置空，不得泄漏敏感演化/回滚关系）、`initial_status`（默认加密；仅当确有必要非敏感状态时方可审慎保留）、`created_at`（默认加密，除非存在明确必要的非敏感时间字段需求）、`scope`、`binding_scope`、`immune`、`trust_tier`；
     * **兜底封闭规则**：任何未列入上述白名单的新增或未知扩展字段一律默认进入密文载荷，严禁残留于明文 YAML、AAD、SQLite 业务字段、FTS5 或向量索引中；`record_key` 永不落盘。
2. **Per-Record HKDF 派生、单次加密铁律与轮换/恢复策略（M-01）**：
   * **废弃持久化计数器的原因**：若将持久化计数器存入 `vault_keys.json` 并共用同一 DEK 直接做 GCM 加密，恢复旧备份或 Git/Time Machine 回滚必然造成计数器回退、触发同一 `(DEK, Nonce)` 灾难性重用；
   * **Per-Record HKDF-SHA256（RFC 5869）方案**：
     * 每次加密生成全新 256-bit (32-byte) CSPRNG 非秘密随机 `msg_salt` 与 96-bit `nonce`；
     * 使用**无歧义的长度前缀二进制编码（`uint16_be(len) + utf8_bytes` 依次编码 `protocol_version`、`purpose="synapse-node-record-key"`、`node_id`、`dek_id`）**作为 HKDF `info`（严禁裸分隔符字符串拼接）；
     * `record_key = HKDF-SHA256(ikm=DEK, salt=msg_salt, info=encoded_info, length=32)`，以该 `record_key` 执行**唯一 1 次** AES-256-GCM 加密。
   * **单次使用绝对铁律**：**同一 `record_key` 绝不允许执行第二次加密**——包括写入失败后重试、密文修复、数据迁移或记录重新加密，任何重新加密均必须生成全新的 256-bit `msg_salt`、全新 `record_key` 与新 `nonce`；
   * **概率边界与轮换阈值准确口径**：256-bit 随机盐在 $q = 2^{24}$ 次派生下的生日界碰撞概率约为 $2^{-209}$，属高强度**概率安全保证**（非数学意义上的绝对零碰撞）。采用 Per-Record HKDF 后，DEK 仅作 HKDF 输入密钥材料，每把 GCM `record_key` 仅调用 1 次（远低于 NIST SP 800-38D §8.3 对单 GCM 密钥随机 IV 的 $2^{32}$ 上限）；因此 `$2^{24}$`（约 1,677 万次）明确定位为**项目自定义的 DEK 派生次数与密钥生命周期轮换阈值**（参考 NIST SP 800-57 结合用途与风险设定），不称作 NIST 规定的 AES-GCM 上限；
   * **DEK 轮换与备份恢复联动**：
     * **日常/恢复轮换（Mint New Active DEK）**：生成新 `active_dek_id` 供后续一切新写入使用，旧 `dek_id` 留在 `vault_keys.json` 中标为 `decrypt_only` 仅供解密历史密文；
     * **全路径恢复强制纪律（P-01）**：不仅 `synapse backup restore` 自动执行原 DEK 降级为 `decrypt_only` 并生成新 `active_dek_id`，包括 **Time Machine、Git 回退、手工文件复制与跨设备恢复** 在内的全部外部恢复路径，恢复后均须强制执行统一命令 `synapse key post-restore-rotate` 完成旧 DEK 降级与新 DEK 签发；**诚实声明**：此项属强制运维恢复纪律，因本地文件系统缺少外部单调状态锚点，文档**不宣称 `synapse doctor` 能自动发现所有手工文件级静默回滚**（仅对可检测痕迹给出告警提示）；
     * **应急轮换（`rotate-dek --reencrypt`）**：怀疑 DEK 泄露时全量以新 DEK + 新 `msg_salt` 重加密；KEK（Keychain 主密钥 / 离线 Recovery Key）轮换仅 $O(1)$ 重封装 `vault_keys.json` 中 DEK。诚实标注：纯 Python `str` 受 GC 管理，仅能以 `bytearray` 尽量缩减明文内存驻留，无法承诺物理内存 100% 零残留；HKDF + AESGCM 在本机环境的运行与性能标为 `[待验证]`。
3. **锁定态槽位策略（D-3 方案 2）**：Phase 3.4 起步阶段 `vault_secret` 默认 `standalone`；需要槽位唯一性时仅在解锁会话内执行校验，不引入锁定态盲索引密钥体系。
4. **数据安全擦除的诚实边界**：
   * 绝不承诺在 macOS APFS/SSD/Git 上实现“100% 物理擦除”；
   * 实行“Born-Secret 凭据防火墙预防优先 + 若明文升级为 `vault_secret`，启用 `secure_delete=ON` 并直接删除活动 `index.db/-wal/-shm` 全量重建新库完成活动层逻辑净化 + 强制告警提示 Git 历史、历史备份包、macOS APFS 快照及 SSD 底层块残留风险”。
5. **可信身份签发与跨进程边界（`CallerGuard`）**：
   * **REST API**：强制 `127.0.0.1` + `Host` 白名单（防 DNS Rebinding）+ 禁用通配 CORS + Bearer Token 服务端哈希校验 $\rightarrow$ 映射服务端不可变 `CallerProfile` 签发内部 `VerifiedCaller`，请求体严禁传权限参数；
   * **MCP Server**：进程启动参数固定绑定 `--caller-profile`，工具 Schema 中**严禁暴露权限参数**；
   * **`include_frozen=True` 三重门禁**：显式参数 + `caller_profile.allow_frozen_read` + 目标舱与隐私级权限；
   * **Python SDK 边界**：强制以 `MemoryOS.open(vault_path, caller_token=...)` 换取模块私有能力对象防误用，但诚实声明同 OS 用户同进程代码无法防恶意直读明文 `.md`，不可信 Agent 必须跨进程隔离。

### 4.3 FTS5 中文检索方案与四段式混合检索（R-08、M-03）
1. **FTS5 分词技术事实与待实测对比**：
   * 已在本机 `SQLite 3.50.4` 内存实测确认：`unicode61` 按 Unicode 类别切词，将 CJK 汉字与相邻 ASCII 字母数字合并为畸形 token，导致中英无空格混排（`采用DDP条款`、`车型T3-Pro配置2*12S`）下中英文与型号均 0 命中；原生 `trigram` 命中 $\ge 3$ 字符词但 2 字中文词（`深圳`/`条款`/`交货`）0 命中。
   * **候选预分词方案（严格防碰撞型号规范化 + 边界隔离）**：
     * **三列权重隔离**：`fts_model_exact`（仅存完整规范化型号 token，最高权重，严禁写入孤立数字、单字母或未经验证的别名，禁止将普通文本碎片拼装为精确型号命中）、`fts_title_tokens`、`fts_body_tokens`；
     * **跨段/跨句边界隔离**：在 `\n` 与句末标点插入边界隔离符 `__seg__`，阻断 2-gram 短语跨字段/跨段落/跨句误拼；
     * **支持分隔符集合内的无冲突型号编码（配合 FTS5 `unicode61 tokenchars '_'` · P-03）**：本编码**仅承诺针对项目明确支持的型号分隔符集合（`_`、`-`、`*`/`×`/数字夹心 `x`、`.`、`/`）实现无冲突规范化编码，不宣称全 Unicode 范围所有字符与标点的通用无损还原**：
       1) 先将原文所有字面下划线 `_` 转义为 `__`（双下划线，确保 `M3_H_10 -> m3__h__10` 绝不与 `M3-10 -> m3_h_10` 碰撞）；
       2) 分隔符独立编码：`- -> _h_`、`*` / `×` / **已识别数字夹心规格型号语境中的 ASCII `x`**（严格限定 `\d+[xX]\d+[a-zA-Z]*`，如 `2x12S`/`700x30C` 与 `2*12S`/`700*30C` 统一归一化为 `2_x_12s`/`700_x_30c`，绝不误改 `X7`/`EXW`/普通英文单词）`-> _x_`、`. -> _d_`（`v2.1 -> v2_d_1`，不与 `v2.10` 发生前缀误匹配）、`/ -> _s_`（`12/142 -> 12_s_142`）；
       3) 精确型号列 `fts_model_exact` 执行完整词元精确匹配（确保 `T3-Pro` 绝不部分/前缀误匹配 `T3-Pro-Max`），索引侧与查询侧**强制调用同一套规范化函数**；
     * **中英切分与 CJK 2-gram**：中英边界切开，CJK 连续串输出重叠 2-gram（$\ge 3$ 字查询发相邻短语查询）。
   * **最终方案不提前拍板**：严禁在实测前宣布自定义预分词优于 `trigram`；须在 `Task 1.4 (test_fts_benchmark.py)` 以 **7 类测试矩阵**（2 字中文、$\ge 3$ 字中文、纯英文/短缩写、产品型号与 5 组必测对抗用例 [`M3_H_10` vs `M3-10`、`2x12S` vs `2*12S`、`X7`/`EXW` 不误改、`v2.1` vs `v2.10`、`T3-Pro` vs `T3-Pro-Max`]、中英无空格混排、跨段/跨字段防误拼负样本、**相似型号与近似配置对抗集**）同台实测，强制同表输出 **7 项指标**（`Recall@5`、`Precision@5`、`FPR_neg`、`型号精确匹配率`、`近似型号误匹配率`、`P95 延迟`、`索引体积与膨胀比`）共同决策 `[待验证]`。
2. **四段式检索与裁决**：
   * Stage 1：`CallerGuard` + 活跃舱 + 沙箱 + `effective_status=='active'` 硬过滤；
   * Stage 2 & 3：FTS5 BM25 + 离线向量 RRF + 1～2 跳四类强边扩散（带度数扇出惩罚）；非免疫节点乘以 ACT-R 保留率（强制 UTC 且 $\Delta t = \max(0, t_{\text{now}} - t_{\text{last}})$）；应用**最低相关性截断门限 $\theta$**（支撑负样本零误召回）；
   * Stage 4：主排序以相关性为主；命中当前 `context_id` 特例时置顶 `[ACTIVE_CONTEXT_OVERRIDE]` 并折叠附带 `[ENTITY_DEFAULT]` 参考；非槽位相关性差值 `< 0.05` 时以 `verified > observed > inferred` 温和裁决；输出必带认知标签。

### 4.4 `Career Distiller` 生涯升维反泛化原则
* 绑定具体实体（`entity_ref != null`）或行业具体数值参数的节点严禁进入 `Core Self`；仅抽象方法论（`entity_ref == null`）允许提名至 `Core Self` 为 `candidate`（跨 $\ge 2$ 舱印证优先），须人工确认转正。

---

## 5. `Memory Evaluation` 严格二分体系与公式契约（R-09）

全部评测采用**合成测试数据**，固定存放在 `Synapse-Core/tests/fixtures/`，仅运行于临时目录，严禁触碰正式 `Memory-Vault`；完整日志独立归档于 `Synapse-Core/logs/tests/`。

### 5.1 第一类：确定性系统不变量（硬门禁 = 100.0%，任一失败阻断进入下阶段）
| 门禁 | 所属阶段 | 核心断言 |
| :--- | :---: | :--- |
| **Eval-1 Rebuild & Version** | Phase 1 | 删 `.synapse/` 重建后节点/非密文强边/版本链/派生状态 100% 一致；追加回滚零环路 |
| **Eval-2 Crash & Idempotency** | Phase 2 | 多点故障注入重启自动恢复 100%、幂等去重 100%、备份还原 `doctor` 零错误 |
| **Eval-3/4/5 Governance & Kernel ACL** | Phase 3 | 跨舱/沙箱/Frozen/未解锁 `vault_secret`/越权内核 Caller 拦截 100%；`candidate` 零提前取代 `active`；4+1 正交唯一性 100%；特例零污染默认态 100%；标签诚实/Strict 证据/作废止损/锁定态重建/Recovery Key 恢复演练全部 100% |
| **Eval-4b Interface ACL Parity** | Phase 4 | REST（Host/CORS/Token）与 MCP（启动绑定无提权参数）与 SDK 同权防绕过 100% |

### 5.2 第二类：检索质量与性能指标（连续统计值，记录固定条件与基线 `[待实测]` · M-04）
* **数据集版本、划分与标定隔离铁律**：
  * 所有合成测试集文件头强制声明 `dataset_version: "1.0.0"`、`schema_version: "2.1.2"`、`random_seed: 20261211`；
  * 标定集（`tests/fixtures/theta_calibration.json`）与最终测试集严格物理隔离，**严禁共享任何查询、答案标签或用于调参的测试结果**，严禁在测试集上事后调整 `theta` 刷分；
  * 纯词法检索评测时 `model_gen_id` 显式填 `null`（`not_applicable`），严禁伪造模型依赖；
  * **负样本严格分池**：库外无关负查询 `Q_neg` 与相似型号对抗负查询 `Q_near_model` 必须分别独立统计，不得混为一池。
* **本项目最低验收样本契约**（注明：以下为本项目自定最低验收测试门槛，不宣称构成通用行业统计充分样本量）：
  * Task 1.4 (`fts_matrix.json`, v1.0.0)：语料 $\ge 120$ 条；7 类场景每类 $\ge 15$ 正查询（`Q_pos >= 105`）、`Q_neg >= 30`、`Q_near_model >= 20` 组、跨段/跨字段负样本 $\ge 15$ 组；
  * Task 1.6 (`eval_phase1.json`, v1.0.0)：$\ge 60$ 节点（$\ge 10$ 多版本链、$\ge 10$ 候选/被拒分支、$\ge 5$ 追加回滚、4 类非密文强边）；
  * Task 2.5 (`eval_phase2.json`, v1.0.0)：$\ge 20$ 故障注入点用例（含 `state_events.jsonl` 与未写 `COMMITTED` 断点）、$\ge 20$ 幂等重放、$\ge 50$ 节点备份还原集；
  * Task 3.5 (`eval_phase3.json`, v1.0.0)：$\ge 120$ 节点（$\ge 4$ 舱含 `Core Self`/`strict`/`balanced`/`fluid`/`frozen`），9 类内核确定性门禁每类 $\ge 15$ 条断言（总计 $\ge 135$ 条）；
  * Task 4.6 (`eval_phase4.json`, v1.0.0)：语料 $N \ge 240$ 条；`Q_pos >= 80`（单跳语义 $\ge 30$、精确词/型号 $\ge 20$、2 跳强边 $\ge 15$、中英跨语种 $\ge 15$）；`Q_neg >= 40`；
  * Task 5.5（压测，seed=20261211）：$N = 10,000$ 合成节点，固定热查询 $\ge 100$ 条。
* **相关性分数映射、混合评分结构与阈值 `theta` 契约（M-04、P-04 · 严禁按单查询动态 Min-Max 归一化）**：
  * **词法固定全局映射（`theta_lexical`）**：SQLite FTS5 `bm25()` 原始值为越小（越负）越相关；强制按单文档自身值执行**固定全局单调映射**（带非负钳位保护，不依赖同查询其他候选分，严禁按单查询动态 Min-Max 归一化）：
    $$s_{\text{lex}}(d) = \frac{\max(0,\, -\text{bm25}(d))}{1 + \max(0,\, -\text{bm25}(d))} \in [0, 1)$$
    `theta_lexical` 判定于转换后的正向分数 $s_{\text{lex}}(d) \ge \theta_{\text{lexical}}$（而非原始负值 `bm25()`）。
  * **混合检索固定计算结构与参数边界（`theta_hybrid`，`[参数经 Task 4.2 / 4.6 独立标定后锁定版本配置]`）**：
    1. **双通道相关度加权 RRF（$s_{\text{rrf}}(d) \in [0, 1]$）**：固定 2 个主召回通道 $m \in \{\text{lex}, \text{vec}\}$（词法分 $s_{\text{lex}}(d) \in [0, 1)$，向量余弦分 $s_{\text{vec}}(d) = \max(0, \cos(q, d)) \in [0, 1]$）；通道排名起点为 **1-based** $r_m(d) \in \{1, \dots, M_m\}$（未入围该通道候选池 $C_m$ 时贡献为 $0$）；固定平滑常数 $k = 60$（或由版本化评分配置锁定 $k \ge 1$），非负权重满足 $w_{\text{lex}} + w_{\text{vec}} = 1$（默认标定初值 $0.5 / 0.5$）；理论满分上界 $\text{RRF}_{\max} = \frac{w_{\text{lex}} + w_{\text{vec}}}{k + 1} = \frac{1}{k + 1}$，归一化分定义为：
       $$\text{RRF}(d) = \sum_{m \in \{\text{lex}, \text{vec}\}} \mathbb{I}(d \in C_m)\frac{w_m \cdot s_m(d)}{k + r_m(d)}, \qquad s_{\text{rrf}}(d) = \frac{\text{RRF}(d)}{\text{RRF}_{\max}} = (k + 1)\cdot \text{RRF}(d) \in [0, 1]$$
    2. **ACT-R 保留率因子（$R_{\text{actr}}(d) \in [R_{\min}, 1.0]$）**：免疫节点（`immune == True`）恒为 $1.0$；非免疫节点按 UTC 时间差 $\Delta t_{\text{days}} = \max(0, t_{\text{now}} - t_{\text{last}})$ 与 `feedback.jsonl` 累计强化次数 $n_{\text{ltp}} \ge 0$ 计算并钳位至 Rigor 配置下界 $R_{\min} \in (0, 1]$：
       $$R_{\text{actr}}(d) = \operatorname{clip}\!\Big((1 + \Delta t_{\text{days}})^{-d_{\text{decay}}} \cdot \big(1 + \beta_{\text{ltp}}\ln(1 + n_{\text{ltp}})\big),\; R_{\min},\; 1.0\Big) \in [R_{\min}, 1.0]$$
       （参数边界：$d_{\text{decay}} > 0$、$\beta_{\text{ltp}} \ge 0$、$0 < R_{\min} \le 1$，永不删文件）。
    3. **受控强边图扩散加分（$g_{\text{graph}}(d) \in [0, G_{\max}]$）**：仅沿经 Stage 1 硬过滤的 4 类强边从 Stage 2 种子集 $S$ 做 $h \in \{1, 2\}$ 跳扩散（跳衰减 $\gamma \in (0, 1)$，边权 $e \in (0, 1]$，出度扇出惩罚 $1/\sqrt{\max(1, \deg(u))}$），并截断于配置上限 $G_{\max} \in [0, 0.30]$：
       $$g_{\text{graph}}(d) = \min\!\left(G_{\max},\; \sum_{u \in S,\, h \in \{1, 2\}} s_{\text{rrf}}(u) \cdot \gamma^h \cdot \frac{\prod e_{\text{path}}}{\sqrt{\max(1, \deg(u))}}\right) \in [0, G_{\max}]$$
    4. **最终混合分固定映射与截断边界**：
       $$s_{\text{hyb}}(d) = \operatorname{clip}\!\Big(\big(s_{\text{rrf}}(d) + g_{\text{graph}}(d)\big) \cdot R_{\text{actr}}(d),\; 0.0,\; 1.0\Big) \in [0, 1]$$
       `theta_hybrid` 判定于 $s_{\text{hyb}}(d) \ge \theta_{\text{hybrid}}$，严禁按每条查询动态归一化。
  * **过滤时机与配置版本绑定铁律**：
    * 阈值过滤发生在**最终相关性打分排序之后、截取 Top-5 之前**，得到最终返回集合 $R_q^{\ge \theta}(5)$（$|R_q^{\ge \theta}(5)| \in [0, 5]$）；
    * 标定产出的参数集与 `theta_lexical` / `theta_hybrid` 必须写入固定版本配置，并强制绑定 **`scoring_config_version`、`model_gen_id`（纯词法为 `null`）与 `dataset_version`**；**严禁假定在某一数据集上标定出的 `theta` 可未经重新标定直接迁移至任意规模或内容分布的新语料**；
    * `Recall@5`、`Hit@5`、`Precision@5`、`MRR`、`FPR_neg` 必须在**完全相同的锁定 `theta`、`scoring_config_version`、`K=5`、`dataset_version`、`random_seed` 与 `model_gen_id`** 下同表输出。
* **精确数学公式**：
  * $\text{Recall@5} = \frac{1}{|Q_{\text{pos}}|}\sum_{q \in Q_{\text{pos}}} \frac{|R_q^{\ge \theta}(5) \cap G_q|}{|G_q|}$（辅报 $\text{Hit@5} = \text{mean}(\mathbb{I}(|R_q^{\ge \theta}(5)\cap G_q|>0))$）
  * $\text{Precision@5} = \frac{1}{|Q_{\text{pos}}|}\sum_{q \in Q_{\text{pos}}} \begin{cases} 0, & |R_q^{\ge \theta}(5)| = 0 \\ \frac{|R_q^{\ge \theta}(5) \cap G_q|}{|R_q^{\ge \theta}(5)|}, & |R_q^{\ge \theta}(5)| > 0 \end{cases}$（同时强制并列报告固定分母参考值 $\text{Precision@5}_{\text{fixed}} = \frac{1}{|Q_{\text{pos}}|}\sum \frac{|R_q^{\ge \theta}(5) \cap G_q|}{5}$）
  * $\text{MRR} = \frac{1}{|Q_{\text{pos}}|}\sum_{q \in Q_{\text{pos}}} \frac{1}{\text{rank}_q}$（$R_q^{\ge \theta}(5)$ 中首个命中 $G_q$ 的 1-based 位次；未命中记 $0$）
  * $\text{FPR}_{\text{neg}} = \frac{1}{|Q_{\text{neg}}|}\sum_{q \in Q_{\text{neg}}} \mathbb{I}(|R_q^{\ge \theta}(5)| > 0)$（仅计库外无关负样本，越低越好；相似型号误匹配率在 `Q_near_model` 上独立统计）
  * **P95 延迟**：预热 10 次后连续 $\ge 100$ 次查询取第 95 百分位（ms），拆项输出 `FTS5_ms / Embed_ms / Vec_ms / Graph_ms`，另报冷启动耗时与硬件信息。

---

## 6. 物理目录边界与遗留目录说明
* **代码工程**：`<code_root>`（`synapse_core/`、`adapters/`、`web_explorer/`、`examples/`、`docs/`、`tests/{unit,eval_suite,fixtures}/`）。
* **终身记忆仓**：`<vault_root>`（权威目录：`core_self/`、`capsules/`、`review_inbox/`、`backups/`，以及后续初始化产生的 `audit/`、`vault.yaml`、`vault_keys.json`；派生目录 `.synapse/` 仅在 Phase 1 实际初始化存储引擎时生成）。
* **遗留空占位目录说明（D-2 合规记录）**：`<vault_root>/frozen_capsules/` 为 Phase 0 初次初始化时创建的**遗留空占位目录**；依据 D-2 方案 1（原地逻辑封存，不物理搬迁目录）及目录安全纪律，**保持为空、不删除、不改名、不迁移，且运行期引擎不得向其写入数据**。
