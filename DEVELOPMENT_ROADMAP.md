# Synapse-Core v2.1.2 分阶段开发路线与原子任务状态表

> **使用规则**：本文件同时作为全量任务清单与任务状态表（`[x]` 已通过实测验收 / `[ ]` 未完成）。每次仅执行 **1 个原子子任务**；未通过对应测试不得标为 `[x]`，也不得进入下游依赖任务。所有测试数据采用合成数据并存于 `tests/fixtures/` 或 `pytest` 内存工厂，仅运行于 `tmp_path` 临时目录，**严禁写入正式 `Memory-Vault`**。
>
> **全局例行交接许可（适用于所有子任务）**：每轮收尾按 `AGENTS.md` 第 3 节执行交接时，例行允许更新本文件对应勾选状态、追加 `CHANGELOG.md`、刷新 `HANDOFF.md`（≤ 80 行）并在 `logs/tests/` 新增独立测试日志文件（不得改写历史日志或旧变更记录），不视作违反子任务“允许修改模块”边界。

---

## 阶段总览与 `Memory Evaluation` 逐层挂锁矩阵

| 阶段 | 核心里程碑 | 阶段状态 | 确定性硬门禁（100%）与检索质量指标 |
| :---: | :--- | :---: | :--- |
| **Phase 0** | 工程准备、目录安全预检、v2.1.2 终审修订固化（禁写业务代码） | `[x]` 已封版 | 目录防覆盖核查 + 五文档与 v2.1.2 边界合规核查（项目负责人已批准封版） |
| **Phase 1** | 核心存储内核（`StorageRepository`、不可变追加版本、FTS5、索引重建） | `[x]` 已完成 | **Eval-1（确定性 100% 已锁定）**：重建一致与版本无环 + **FTS5 七类 7 项指标合成语料已实测（万级规模外推已由 Task 5.5 实测闭合：N=10,000 下 FTS5/Kernel 词法 P95 < 3 ms）** |
| **Phase 2** | 数据一致性（`TransactionalStore`、`vault.lock`、7 步持久化、体检、备份） | `[x]` 已完成 | **Eval-2（确定性 100% 已锁定）**：22 故障注入恢复 + 22 幂等重放 + 56 节点备份还原 `doctor` 零错误 |
| **Phase 3** | 认知治理与安全（`MemoryKernel`、空间/Rigor、特例冲突、加密与内核 ACL） | `[x]` 已完成 | **Eval-3/4/5（确定性 100% 已锁定）**：128 节点 5 舱 + Core Self，9 类门禁 144/144 断言（隔离与内核 ACL、版本/候选/特例、标签/证据/止损、锁定态重建与 Recovery 演练），项目负责人已批准封口 |
| **Phase 4** | 离线向量、四段式检索、SDK/REST/MCP 与外围 Adapter | `[x]` 已完成 | **Eval-4b（确定性 100% 已锁定）**：MCP/REST/SDK 同权防绕过 + **Eval-6（Apple M1 Pro 真机基线）**：`bge-m3-onnx-int8-v1`（锁定 `FPR_neg=0.0000` / 诊断跨语种 `1.0000` / P95 `34.86 ms`）vs `multilingual-e5-small-onnx-int8-v1`（P95 `18.56 ms`）；**D-4 已拍板 `bge-m3-onnx-int8-v1` 默认 / `multilingual-e5-small-onnx-int8-v1` 低内存备选**，项目负责人已批准封口 |
| **Phase 5** | 三合一极简白盒 Web Explorer 可视化管理与 Mac 启动脚本 | `[x]` 已完成 | **三视图全通过**（视图 1 待审与健康收件箱 / 视图 2 六区档案与时间线 / 视图 3 局部星图与只读衰减，零 CDN + Node.js 沙盒 9/9）+ **Apple M1 Pro 万级压测基线**（`N=10,000`，`rebuild-index` ~23.5–26.5s、`Doctor` ~16–18.5s 零错、FTS5/Kernel 词法 P95 `< 3 ms`、1～2 跳星图 P95 `~5 ms`、峰值 RSS `~124–144 MiB`，全量 349/349 绿灯），项目负责人已批准封口 |
| **Phase 6** | 睡眠整理、生涯升维、多宿主并发模型重刷与贾维斯契约验证 | `[x]` 已完成 | **全阶段 34/34 锁定**：睡眠整理两阶段零密钥协议（MCP 8 工具 + Rigor 门禁）+ 生涯升维 100% 反泛化护栏与 D-2 原地封存 + 多宿主 `spawn` 并发零死锁/100% 单赢家与 `384d↔1024d` 权威 SHA-256 零变动无损重刷 + 贾维斯多模态信封校验与冷却/免打扰/日上限 100% 抑噪模拟，全套 Eval 41/41 + 全量回归 365/365 绿灯，项目负责人已批准全阶段最终封口 |

---

## Phase 0：工程准备与架构固化

### `[x]` Task 0.1 — 双目标目录独立安全预检与空目录骨架初始化
* **开发目标**：分别检查 `Synapse-Core` 与 `Memory-Vault` 是否存在、是否为空、是否可写；确认零冲突后仅创建空目录骨架。
* **前置依赖**：无。
* **允许修改的文件或模块**：`<code_root>/` 与 `<vault_root>/` 空目录结构。
* **禁止修改的模块**：`<code_root>` 与 `<vault_root>` 之外的其他已有项目；严禁在 `<vault_root>` 内创建任何测试文件、数据库、密钥、索引或测试数据。
* **具体交付物**：双目录独立预检记录与空目录骨架（注：`Memory-Vault/frozen_capsules/` 作为遗留空占位目录保持为空、不删不改不迁）。
* **验收标准**：独立报告两目录状态；`Memory-Vault` 文件总数 = `0`。
* **必须执行的测试**：`python3` 双目录独立预检脚本与 `find` 文件数核查（日志存于 `logs/tests/phase0_check.log`）。
* **失败处理**：任一目标目录若已存在，立即停止对应初始化并汇报，严禁覆盖、清理、迁移或重命名。

### `[x]` Task 0.2 — 五文档规范、全量任务拆分与 v2.1.1/v2.1.2 修订落盘
* **开发目标**：落盘并按批准的 `v2.1.1`（R-01～R-12 及 4 项勘误）与 `v2.1.2`（M-01～M-06 及封版微补丁 P-01～P-04，方案 A 保持 34 任务）清单修订五文档。
* **前置依赖**：`0.1`。
* **允许修改的文件或模块**：`AGENTS.md`、`docs/ARCHITECTURE_v2.1.md`、`DEVELOPMENT_ROADMAP.md`、`HANDOFF.md`、`CHANGELOG.md`。
* **禁止修改的模块**：`synapse_core/` 业务代码目录、`Memory-Vault/`、`logs/tests/phase0_check.log`、`logs/tests/phase0_v211_check.log`、`logs/tests/phase0_final_check.log`。
* **具体交付物**：修订后的五份规范文档（`CHANGELOG.md` 保留 `[0.0.1]`、`[0.0.2]`、`[0.0.3]` 并追加 `[0.0.4]`）。
* **验收标准**：`AGENTS.md` ≤ 1 页；`HANDOFF.md` ≤ 80 行；0 个业务 `.py` 文件；34 个任务结构不变且五文档规则零冲突。
* **必须执行的测试**：Phase 0 v2.1.2 封版微补丁合规核查命令（见 Task 0.3）。
* **失败处理**：发现遗漏或篇幅超限即在 Phase 0 内修正，不得进入 Phase 1。

### `[x]` Task 0.3 — Phase 0 合规复核、日志归档与停步汇报
* **开发目标**：重跑 Phase 0 封版前合规核查脚本，新增归档 `logs/tests/phase0_seal_check.log`（完整保留 `phase0_check.log`、`phase0_v211_check.log`、`phase0_final_check.log`），严格区分“文档修订完成”、“最终设计封版通过”与“工程测试待验证”，停步等待批准。
* **前置依赖**：`0.1`、`0.2`。
* **允许修改的文件或模块**：`logs/tests/phase0_seal_check.log`、`HANDOFF.md`、`CHANGELOG.md`。
* **禁止修改的模块**：业务代码目录、`Memory-Vault/`、既有历史日志。
* **具体交付物**：`logs/tests/phase0_seal_check.log` 与 Phase 0 最终核查报告。
* **验收标准**：所有文档与目录边界核查项实测通过且未启动 Phase 1；未实测工程项全部标为 `[待验证]`。
* **必须执行的测试**：运行 `python3` 目录/文档行数/零 `.py`/零 Vault 文件/历史日志与跨文档一致性核查命令并输出至 `logs/tests/phase0_seal_check.log`。
* **失败处理**：任一核查项失败须如实报告并停步。

---

## Phase 1：核心存储内核（零大模型独立可运行底座）

### `[x]` Task 1.1 — 工程包配置、路径守卫与本机 Python 依赖兼容探测
* **开发目标**：建立 `pyproject.toml`、`synapse_core/__init__.py`、`synapse_core/config.py` 与目标路径防覆盖初始化守卫；在本机实测 Python 3.14.2 对核心依赖（`pydantic`/`pytest`/`cryptography`/`keyring`/`sqlite-vec`/`onnxruntime`）预编译 Wheel 兼容性 `[待验证]`，必要时锁定 Python 3.12/3.13 venv。
* **前置依赖**：Phase 0（含 v2.1.2 最终修订）获项目负责人审核批准。
* **允许修改的文件或模块**：`pyproject.toml`、`synapse_core/__init__.py`、`synapse_core/config.py`、`tests/unit/test_config_guard.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、正式 `Memory-Vault/`、`web_explorer/`、`adapters/`。
* **具体交付物**：可本地安装导入的最小包骨架、路径守卫单元测试与依赖兼容性实测记录。
* **验收标准**：`synapse_core` 可正常导入；对已存在非空目录触发防覆盖拦截；依赖兼容探测有真实输出记录。
* **必须执行的测试**：`pytest tests/unit/test_config_guard.py`（测试数据：`tmp_path` 内存构造目录）+ 本机依赖 wheel 探测命令。
* **失败处理**：如 Python 3.14.2 缺少关键 wheel，如实报告并按批准锁定兼容 Python 版本 venv，严禁隐瞒或跳过。

### `[x]` Task 1.2 — v2.1.2 核心数据模型契约（节点、强边、`provenance`、`StateEvent` 与合法组合校验）
* **开发目标**：实现 `schema_version: "2.1.2"` 的 `MemoryNode`、`MemoryEdge`、`RelationRef`、`Provenance`、`ModalityAttachment`、`ContextTrigger`、`StateEvent`（含 `event_id`、`prev_event_hash`、`expected_predecessor_id` 及 `APPROVE`/`REJECT`/`ARCHIVE`/`RESOLVE_CONFLICT` 事件类型）、`FeedbackEvent` Pydantic v2 模型；落实 `relations[]`、`initial_status`、`supersedes`、`reverted_from`、UTC ISO-8601 (`Z`)、表 A 单行交叉不变量、禁空字符串、`<type>:<slug>` 与宽容 `schema_version` 迁移入口。
* **前置依赖**：`1.1`。
* **允许修改的文件或模块**：`synapse_core/kernel/models.py`、`tests/unit/test_models.py`、`tests/fixtures/sample_nodes.json`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/config.py`、`synapse_core/storage/`、正式 `Memory-Vault/`。
* **具体交付物**：数据模型契约模块、合成节点样本集与模型校验单测。
* **验收标准**：非法 `zone`/边/空间交叉组合/`core_self` 带 `context_override`/`(candidate, verified)`/空字符串/非 UTC 时间均被拒绝；未知扩展字段宽容保留。
* **必须执行的测试**：`pytest tests/unit/test_models.py`（测试数据：`tests/fixtures/sample_nodes.json` + 边界构造）。
* **失败处理**：对照 `docs/ARCHITECTURE_v2.1.md` 第 2.4 与 3.1 节逐项修正直至 100% 契合。

### `[x]` Task 1.3 — 权威文件读写层（不可变 `.md`、7 步持久化写盘与追加式 `audit/*.jsonl`）
* **开发目标**：实现非密文 `MemoryNode` 与 YAML+Markdown 双向无损序列化、`capsule.yaml` 读写、`audit/state_events.jsonl` 与 `audit/feedback.jsonl` 追加写盘；实现单文件持久化落盘器（`.tmp` $\rightarrow$ `flush` + macOS `F_FULLFSYNC`/降级 `fsync` $\rightarrow$ `os.replace` $\rightarrow$ 父目录 `fsync`）及 SHA256 计算。
* **前置依赖**：`1.2`。
* **允许修改的文件或模块**：`synapse_core/storage/vault_files.py`、`tests/unit/test_vault_files.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、正式 `Memory-Vault/`。
* **具体交付物**：权威文件读写层与持久化/无损往返单测（并记录 macOS APFS `F_FULLFSYNC` 与父目录 `fsync` 实测结果）。
* **验收标准**：中英文、特殊字符、`relations[]` 与全字段往返 100% 无损；写入中途异常不破坏旧文件；`F_FULLFSYNC` 行为有真实实测日志。
* **必须执行的测试**：`pytest tests/unit/test_vault_files.py`（测试数据：`tests/fixtures/sample_nodes.json` + `tmp_path`）。
* **失败处理**：排查 YAML 转义、文件权限或 macOS `fcntl` 兼容异常后复测。

### `[x]` Task 1.4 — SQLite 派生索引与 FTS5 七类中文检索实测对比层（方案 A · 双测试文件职责切分）
* **开发目标**：
  * `sqlite_store.py` / `test_sqlite_store.py`：实现 `.synapse/index.db` 初始化（`WAL`、`busy_timeout=5000`、`secure_delete=ON`、`foreign_keys=ON`、`PRAGMA user_version`、`projection_meta` 记录 `last_processed_event_id` + `last_processed_event_hash` 并与 `last_applied_event_id` 区分）；落实并实测 5 个正交部分唯一索引、表 A 单行 CHECK（显式兼容 `vault_secret` 锁定态不透明存根豁免已加密列非空约束）与 **`ever_activated: 1 -> 0` 数据库防误写触发器护栏**（明确触发器不承担历史真相职责）。
  * `fts_tokenizer.py` / `test_fts_benchmark.py`：实现三列 FTS5（`fts_model_exact`/`fts_title_tokens`/`fts_body_tokens`）与**针对项目支持分隔符集合（`_`、`-`、`*`/`×`/数字夹心 `x`、`.`、`/`）的无冲突型号规范化编码**（索引与查询共用函数，`__seg__` 段落隔离，不宣称全 Unicode 通用无损），并与原生 `trigram` 在 7 类矩阵上同台实测 `[待验证]`。
* **前置依赖**：`1.2`。
* **允许修改的文件或模块**：`synapse_core/storage/sqlite_store.py`、`synapse_core/storage/fts_tokenizer.py`、`tests/fixtures/fts_matrix.json`、`tests/fixtures/theta_calibration.json`、`tests/unit/test_sqlite_store.py`、`tests/unit/test_fts_benchmark.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、`synapse_core/storage/vault_files.py`、正式 `Memory-Vault/`。
* **具体交付物**：SQLite 存储层、FTS5 预分词器与 7 类矩阵 7 项指标同表实测报告（日志存 `logs/tests/`，固定全局 $s_{\text{lex}}$ 映射、禁动态归一化与双分母公式见 `ARCHITECTURE` 第 5.2 节，纯词法 `model_gen_id=null`，绑定 `scoring_config_version` 与 `dataset_version`）。
* **验收标准**：
  * `test_sqlite_store.py`：5 个部分唯一索引、单行 CHECK（含 `vault_secret` 锁定态存根）、`projection_meta` 游标及 `ever_activated: 1 -> 0` 防误写触发器在真实 SQLite 3.50.4 通过；
  * `test_fts_benchmark.py`：5 组必测对抗用例全通过（`M3_H_10` vs `M3-10`、`2x12S` vs `2*12S`、`X7`/`EXW` 不误改、`v2.1` vs `v2.10`、`T3-Pro` vs `T3-Pro-Max`）；在 `fts_matrix.json`（v1.0.0，seed=20261211，语料≥120、`Q_pos≥105`、`Q_neg≥30`、`Q_near_model≥20`、跨段负样本≥15）上同表输出 7 项指标（`Recall@5`、`Precision@5`、`FPR_neg`、型号精确匹配率、近似型号误匹配率、`P95`、索引体积）供实测定案。
* **必须执行的测试**：`pytest tests/unit/test_sqlite_store.py tests/unit/test_fts_benchmark.py`（测试数据：`tests/fixtures/fts_matrix.json`、`theta_calibration.json`）。
* **失败处理**：若某 SQL 约束或分词指标不达标，依据实测数据调整并记录决策。

### `[x]` Task 1.5 — 纯底层 `StorageRepository` 与不可变追加版本推导引擎（方案 A · 版本/事件派生测试专责）
* **开发目标**：构建纯底层 `StorageRepository`（绝不引入通用动态 Hook），提供底层读写、`state_events.jsonl` 追加及确定性状态推导（以不可变历史事件作为 `ever_activated` 唯一事实来源，推导 `effective_status` 与反向 `superseded_by`，支持 `candidate -> archived` 且 `ever_activated=0`）；强制单 SQLite 事务内“先降前驱为 `superseded` 再升新版为 `active`”；实现追加式回滚（`reverted_from` 零环路）、处理游标 `(last_processed_event_id, last_processed_event_hash)` 推进（与 `last_applied_event_id` 区分）、以及**多设备分叉双向隔离与后继事件隔离传播**（依赖被隔离分支的后继事件默认继承 `conflict_quarantined` 不参与投影，仅显式 `RESOLVE_CONFLICT` 建立新合法谱系后允许恢复，绝不按文件行序选赢家、绝不改写原始事件）。
* **前置依赖**：`1.3`、`1.4`。
* **允许修改的文件或模块**：`synapse_core/storage/repository.py`、`tests/unit/test_versioning_immutable.py`（联调补正 `synapse_core/storage/sqlite_store.py` 1 行非规范 CHECK，详见 `CHANGELOG [0.0.13]`）。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、正式 `Memory-Vault/`。
* **具体交付物**：`StorageRepository` 与 `test_versioning_immutable.py`（专责版本状态机、历史激活派生、分叉后继隔离与删除重建测试）。
* **验收标准**：历史 `.md` 覆盖与回滚字节哈希 0 改动；`candidate` 及 `candidate->archived/rejected` 不触发 supersession；验证数据库层 `DELETE+INSERT` 篡改后经不可变事件重放/重建仍恢复真实 `ever_activated=1`；同一 `event_id` 重复重放严格幂等；模拟双设备分叉 `APPROVE(V2a)`/`APPROVE(V2b)` 及其下游后继事件时，根事件与全部后继事件均继承 `conflict_quarantined` 不进入有效投影且处理游标正常推进不卡死，追加 `RESOLVE_CONFLICT` 后可按新谱系恢复。
* **必须执行的测试**：`pytest tests/unit/test_versioning_immutable.py`（测试数据：`tmp_path` 合成版本树与分叉/后继事件流）。
* **失败处理**：复查状态优先级推导、事务内更新顺序、后继隔离传播与游标推进逻辑直至全通。

### `[x]` Task 1.6 — `rebuild-index` CLI 与 Phase 1 `Memory Evaluation`（Eval-1 锁）
* **开发目标**：实现从权威数据源层无损重建 `.synapse/index.db` 与 `CLI` 命令；搭建 `tests/eval_suite/` 并编写 `eval_phase1.json`（v1.0.0，≥60 节点，含≥10 多版本链、≥10 候选/被拒分支、≥5 追加回滚、4 类非密文强边），锁死 Eval-1 确定性 100%。
* **前置依赖**：`1.5`。
* **允许修改的文件或模块**：`synapse_core/doctor/rebuilder.py`、`synapse_core/interfaces/cli.py`、`tests/fixtures/eval_phase1.json`、`tests/eval_suite/test_eval_phase1.py`（遗留边界与 Phase 1 收口锁顺序核查定向补正 `sqlite_store.py`、`vault_files.py`、`repository.py`，详见 `CHANGELOG [0.0.14]`～`[0.0.15]`）。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、`synapse_core/storage/vault_files.py`、正式 `Memory-Vault/`。
* **具体交付物**：`rebuild-index` CLI、Phase 1 Eval-1 脚本与实测验收日志。
* **验收标准**：删除临时 Vault 整个 `.synapse/` 后重建，节点数、非密文 4 类强边、`effective_status`、`ever_activated`、`superseded_by`、LTP 计数与 FTS 召回 **100% 一致**。
* **必须执行的测试**：`pytest tests/unit/ tests/eval_suite/test_eval_phase1.py`（测试数据：`tests/fixtures/eval_phase1.json`）。
* **失败处理**：重建丢失任一元数据、状态或强边则回修序列化/重放逻辑，严禁进入 Phase 2。

---

## Phase 2：数据一致性、事务恢复与备份

### `[x]` Task 2.1 — `TransactionalStore`、`vault.lock` 跨进程锁与 `tx_journal` 幂等协议
* **开发目标**：显式组合包装 `StorageRepository` 实现 `TransactionalStore`；落地 `.synapse/vault.lock`（单写入者串行化 + 持锁后先核验 `projection_meta` 的 `(last_processed_event_id, last_processed_event_hash)` 追平 `state_events.jsonl` 末尾再做唯一性预检）、统一覆盖节点与 `state_events.jsonl` 的 `tx_journal.jsonl`（首次创建 `fsync` 父目录，每条状态 `flush + fsync`）及 `idempotency_key` 幂等去重。
* **前置依赖**：`1.6`。
* **允许修改的文件或模块**：`synapse_core/storage/locks.py`、`synapse_core/storage/journal.py`、`synapse_core/storage/transactional_store.py`、`tests/unit/test_tx_journal_and_lock.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、`synapse_core/storage/repository.py`（除非修复已记录缺陷）、正式 `Memory-Vault/`。
* **具体交付物**：事务包装层、跨进程锁与并发/投影滞后/幂等单测。
* **验收标准**：重复 `idempotency_key` 仅产生 1 份文件与 1 条节点；多进程并发抢占批准同一前驱仅 1 个成功且不脏写 `state_events.jsonl`；故意制造 SQLite 投影滞后于事件日志时仍拒绝接受第二个正式后继。
* **必须执行的测试**：`pytest tests/unit/test_tx_journal_and_lock.py`（测试数据：多进程 `tmp_path` 合成并发测试）。
* **失败处理**：排查锁超时、journal 刷盘时机或幂等表唯一约束后复测。

### `[x]` Task 2.2 — 多环节故障注入与启动自动崩溃恢复引擎
* **开发目标**：在 7 步持久化协议各节点注入可控测试故障，实现“文件已落盘但索引未提交 / 事务未结单”的有限重试与重启自动按 `tx_id` 幂等重放恢复；并以构造/启动分离（Plan A `TransactionalStore.open()` + 统一 `@_require_service_ready` 守卫 + `vault_root` 末端符号链接前置校验）锁定正式启动边界。
* **前置依赖**：`2.1`。
* **允许修改的文件或模块**：`synapse_core/storage/recovery.py`、`synapse_core/storage/transactional_store.py`、`synapse_core/config.py`（终审收口授权修复 `vault_root` 符号链接校验）、`tests/unit/test_crash_recovery.py`、`tests/unit/test_config_guard.py`、`tests/unit/test_tx_journal_and_lock.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、正式 `Memory-Vault/`。
* **具体交付物**：崩溃自愈恢复引擎、Plan A 强制启动守卫与分环节故障注入测试集（`SYNAPSE-HO-20261214-T2.2-CLOSEOUT-04`）。
* **验收标准**：模拟 `PENDING` 后中断、`FILE_COMMITTED` 后中断（含 `state_events.jsonl`）、SQLite 提交失败、**SQLite 已提交但 `tx_journal` 未写 `COMMITTED`** 五种故障，重启恢复后权威文件与 SQLite **100% 一致**且零脏文件残留；未经 `open()` 的正式业务读写全部被拒，旧版 `user_version=1` SQLite 不被篡改，同进程多线程与多进程并发 `open()` 串行无死锁。
* **必须执行的测试**：`pytest tests/unit/test_config_guard.py tests/unit/test_tx_journal_and_lock.py tests/unit/test_crash_recovery.py` 及全量 `tests/unit/ tests/eval_suite/test_eval_phase1.py`（日志：`logs/tests/task_2_2_closeout_check.log`）。
* **失败处理**：补全故障状态机边界分支并复测。

### `[x]` Task 2.3 — SHA256 哈希对账清单与手工改文件增量同步
* **开发目标**：实现 `sync_manifest` 扫描对账器，识别外部手工修改、新增、删除文件或损坏 YAML，安全增量同步并隔离损坏文件告警不崩库；并在方案 1 与 Closeout 授权下补齐 `repository.py` / `transactional_store.py` 统一权威事件前驱校验（`validate_state_event_against_projection()`）、Q1-Strict 日志损坏隔离、D-04 按需权威引用回读闭包与逻辑只读契约，由 `SyncReconciler` 100% 复用 `derive_version_projection()`。
* **前置依赖**：`2.2`。
* **允许修改的文件或模块**：`synapse_core/storage/sync_reconciler.py`、`synapse_core/storage/repository.py`（方案 1 授权定向加固状态机重放与写入校验）、`synapse_core/storage/transactional_store.py`（Closeout `SYNAPSE-HO-20261214-T2.3-CLOSEOUT-START-01` 授权接入 D-03 统一事件写入前校验）、`tests/unit/test_sync_reconciler.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/journal.py`、`recovery.py`、`sqlite_store.py`、`vault_files.py`、`locks.py`、`config.py`、正式 `Memory-Vault/`。
* **具体交付物**：哈希增量对账器、方案 1 状态机重放加固、Closeout 定点收口与 D-04 按需权威引用回读最终补丁及 30 项专项测试（`SYNAPSE-HO-20261214-T2.3-CLOSEOUT-FINAL-PATCH-DONE-02`，项目负责人正式验收 PASS）。
* **验收标准**：外部修改/增删临时 `.md`/`capsule.yaml`/`state_events.jsonl`/`feedback.jsonl` 或写入损坏 YAML/JSONL、篡改不可变版本字段、企图删除已激活/被引用节点（含 SQLite 删边后的按需权威传递闭包）、多级目录符号链接、未审批 `Core Self`/`Strict` 激活、未结事务 `tx_journal` 等场景全部按预期同步或隔离；`inspect()`/`dry_run=True` 遵循逻辑只读契约（SQLite `?mode=ro` + `PRAGMA query_only=ON`，不自动创建 `vault.lock`）；`H_good` 精确恢复 + 真实子进程 `SIGKILL` 幂等恢复对齐 `rebuild-index`；多进程并发不死锁。
* **必须执行的测试**：`pytest tests/unit/test_sync_reconciler.py` 及全量 `tests/unit/ tests/eval_suite/test_eval_phase1.py`（30/30 专项通过、238/238 全量通过；日志：`logs/tests/task_2_3_check.log`、`logs/tests/task_2_3_closeout_check.log`、`logs/tests/task_2_3_closeout_final_patch_check.log`）。
* **失败处理**：修复异常捕获与增量 FTS 更新逻辑后复测。

### `[x]` Task 2.4 — `Memory Doctor` 六项健康体检引擎与 CLI
* **开发目标**：实现 `synapse doctor` 6 项自动体检（哈希失步、双有效槽位/版本链异常、`Strict` 舱缺 `provenance`、本地来源/附件断链、源文档 `content_hash` 漂移、待审池积压）及 `PRAGMA user_version` 版本检测。
* **前置依赖**：`2.3`。
* **允许修改的文件或模块**：`synapse_core/doctor/health_check.py`、`synapse_core/interfaces/cli.py`、`tests/unit/test_doctor.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/journal.py`、正式 `Memory-Vault/`。
* **具体交付物**：`Memory Doctor` 只读体检模块、`cli.py` `doctor` 子命令与 9 项 6 类缺陷合成检测单测（`SYNAPSE-HO-20261214-T2.4-DONE-01`）。
* **验收标准**：人工构造的 6 类缺陷 100% 检出并精确定位文件与节点 ID；兼容 `rebuild-index` 后空 `sync_manifest` 零误报；严格只读且零重型 ML 冷加载。
* **必须执行的测试**：`pytest tests/unit/test_doctor.py` 及全量回归（9/9 专项通过、247/247 全量通过，日志：`logs/tests/task_2_4_check.log`）。
* **失败处理**：补全漏检检查项并复测。

### `[x]` Task 2.5 — Vault 快照备份还原与 Phase 2 `Memory Evaluation`（Eval-2 锁）
* **开发目标**：实现权威数据源快照打包与干净临时目录无损还原校验（排除派生 `.synapse/` 自动重建，并预留备份还原后触发 `active_dek_id` 切换钩子）；构建 `eval_phase2.json`（v1.0.0，≥20 故障注入点用例、≥20 幂等重放、≥50 节点备份还原集）锁死 Eval-2 = 100%。
* **前置依赖**：`2.4`。
* **允许修改的文件或模块**：`synapse_core/storage/backup.py`、`tests/fixtures/eval_phase2.json`、`tests/eval_suite/test_eval_phase2.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/models.py`、正式 `Memory-Vault/`。
* **具体交付物**：权威快照备份还原模块、Eval-2 基准集（22 故障注入 + 22 幂等重放 + 56 节点备份集）与 Eval-1/Eval-2 全量联测通过日志（`SYNAPSE-HO-20261214-T2.5-DONE-01`）。
* **验收标准**：备份包在全新临时目录还原并重建索引后 `doctor` 零错误，Eval-1 与 Eval-2 均 100%。
* **必须执行的测试**：`pytest tests/unit/ tests/eval_suite/test_eval_phase1.py tests/eval_suite/test_eval_phase2.py`（252/252 全部通过，日志：`logs/tests/task_2_5_check.log`）。
* **失败处理**：修复备份漏打包或还原失真问题，严禁进入 Phase 3。

---

## Phase 3：记忆分类、版本治理与权限系统

### `[x]` Task 3.1 — 空间拓扑引擎（`Core Self` 晋升 + 原地逻辑封存 `Capsules` + `Entity Sandbox`）
* **开发目标**：实现记忆舱注册与状态机（`active -> distilling[只读] -> frozen -> active`，以及 `distilling -> active` 取消回退），严格遵守 D-2 原地逻辑封存（仅改 `capsules/<id>/capsule.yaml`，绝不写入遗留空目录 `frozen_capsules/`）；实现 `Core Self` 晋升门禁（AI 仅可写 `(candidate, observed/inferred)`，人工 `APPROVE` 后转 `(active, verified)`）。
* **前置依赖**：`2.5`。
* **允许修改的文件或模块**：`synapse_core/kernel/spaces.py`、`tests/unit/test_spaces.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/journal.py`、`synapse_core/storage/recovery.py`、正式 `Memory-Vault/`。
* **具体交付物**：空间拓扑治理模块（`SpaceTopologyEngine` + 内核级 `Frozen` 硬过滤 + `Entity Sandbox` 隔离）与 5 项状态机/门禁单测（`SYNAPSE-HO-20261215-T3.1-DONE-01`）。
* **验收标准**：未确认写入无法激活 `Core Self`；`distilling` 态拒绝新写；`frozen` 舱常规检索 0 命中且路径零变动。
* **必须执行的测试**：`pytest tests/unit/test_spaces.py` 及全量回归（5/5 专项通过、257/257 全量通过，日志：`logs/tests/task_3_1_check.log`）。
* **失败处理**：收紧状态转换守卫并复测。

### `[x]` Task 3.2 — 三挡 `Rigor Profiles` 策略引擎与选择性 ACT-R 衰减
* **开发目标**：实现 `strict / balanced / fluid` 跨表策略校验（落实表 B 全部规则）与仅对 `immune==False` 生效的 ACT-R 幂律权重计算（强制 UTC 与 $\Delta t = \max(0, \dots)$，支持模拟时间偏移 `+N 天`，绝不物理删除文件）。
* **前置依赖**：`3.1`。
* **允许修改的文件或模块**：`synapse_core/kernel/rigor.py`、`synapse_core/kernel/decay.py`、`tests/unit/test_rigor_and_decay.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/`、正式 `Memory-Vault/`。
* **具体交付物**：Rigor 引擎、ACT-R 衰减计算器与 18 项表 B/衰减/时钟回拨单测（`SYNAPSE-HO-20261215-T3.2-DONE-01`）。
* **验收标准**：模拟 `+365 天` 免疫节点保持 `1.0`、非免疫降权且文件完好；模拟时钟回拨 $\Delta t < 0$ 无异常；表 B 全部非法组合被拒绝。
* **必须执行的测试**：`pytest tests/unit/test_rigor_and_decay.py` 及全量回归（18/18 专项通过、275/275 全量通过，日志：`logs/tests/task_3_2_check.log`）。
* **失败处理**：核对表 B 策略矩阵与衰减钳位边界后复测。

### `[x]` Task 3.3 — 特例防误覆盖、冲突待审流与 `MemoryKernel` 显式写入管线
* **开发目标**：构建显式固定线性步骤 `MemoryKernel`（绝不使用动态 Hook）；实现 `entity_default` vs `context_override` 分离写入、`strict` 舱非确认默认变更拦截入 `review_inbox/`、人工裁决流（批准覆盖 $\rightarrow$ 单调置 `ever_activated=1` 且旧版推导 `superseded` / 转为特例 / 拒绝 `rejected`）。
* **前置依赖**：`3.2`。
* **允许修改的文件或模块**：`synapse_core/kernel/conflict.py`、`synapse_core/kernel/memory_kernel.py`、`tests/unit/test_conflict_and_kernel.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/repository.py`、正式 `Memory-Vault/`。
* **具体交付物**：`MemoryKernel` 显式固定管线编排器、冲突路由与裁决器及 4 项端到端单测（`SYNAPSE-HO-20261215-T3.3-DONE-01`）。
* **验收标准**：单次特例零污染长期默认态；候选版本绝不提前取代 `active`；批准后单调生效且双向可查；拒绝后不阻断后续新候选。
* **必须执行的测试**：`pytest tests/unit/test_conflict_and_kernel.py` 及全量回归（4/4 专项通过、279/279 全量通过，日志：`logs/tests/task_3_3_check.log`）。
* **失败处理**：核查状态机与管线执行顺序后复测。

### `[x]` Task 3.4 — 隐私宪章、`CallerGuard`、凭证防火墙与 Per-Record HKDF `vault_secret` 加密/恢复
* **开发目标**：实现可信身份验证与 `CallerGuard`（Token 哈希 $\rightarrow$ 不可变 `CallerProfile`、`include_frozen` 三重门禁、模块私有 `VerifiedCaller`）；实现凭据防火墙；实现 `vault_secret` 最小暴露封闭白名单双层信封（仅允许无语义 `id`、`schema_version`、`privacy_level`、不透明无语义 `capsule_id`、默认 `"[LOCKED SECRET]"` 的 `public_alias` 与 `crypto` 头留明文并全量入 AAD；`zone`/`initial_status`/`supersedes`/`reverted_from`/`created_at`/`scope`/`binding_scope`/`immune`/`trust_tier` 及所有未知扩展字段一律默认加密）+ **Per-Record HKDF-SHA256（RFC 5869）+ AES-256-GCM**（256-bit 随机 `msg_salt`、长度前缀二进制编码 `info`、单次 `record_key` 绝不复用、`2^24` 项目自定义 DEK 派生轮换阈值、全路径恢复强制执行 `synapse key post-restore-rotate` 将原 DEK 降级 `decrypt_only` 并生成新 `active_dek_id` [不宣称 `doctor` 自动识别全部静默手工回滚]、D-3 方案 2 默认 `standalone`/解锁态槽位校验、KEK $O(1)$ 重封装与 `rotate-dek --reencrypt`、macOS Keychain 与离线 Recovery Key 恢复演练）；落实明文升密文逻辑净化告警及锁定态不透明存根/解锁态重建分离。
* **前置依赖**：`3.3`。
* **允许修改的文件或模块**：`pyproject.toml`、`synapse_core/kernel/security.py`、`synapse_core/storage/crypto.py`、`synapse_core/storage/backup.py`、`synapse_core/doctor/rebuilder.py`、`synapse_core/kernel/memory_kernel.py`、`tests/unit/test_security_and_crypto.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/journal.py`、正式 `Memory-Vault/`。
* **具体交付物**：`security.py`、`crypto.py`、`backup.py`（`0o600` 权限与 Task 2.5 P3 收口）、`rebuilder.py`（锁定态不透明存根与解锁态纯内存上下文）、`memory_kernel.py`（安全/加密固定管线、`require_caller` 全入口 ACL 强制守卫与 Task 3.3 P2 收口）及 7 项攻防单测（`SYNAPSE-HO-20261215-T3.4-P0FIX-02`；隔离测试用 `InMemoryKeychainBackend`，本机探测确认 `keyring.backends.macOS.Keyring`，真实交互式写入标记 `[待验证]`）。
* **验收标准**：篡改任一 AAD 字段（含 `msg_salt`/`nonce`/`dek_id`/`id`）解密必抛 `InvalidTag`；检验最小暴露明文白名单（确认 `zone`/`supersedes`/`created_at`/`scope`/`trust_tier`/未知字段绝不泄露至明文头、SQLite 业务列、FTS5 或向量索引）；覆盖失败重试、旧备份还原再写入、`post-restore-rotate`、重加密迁移边界测试，验证每次生成全新 `msg_salt` 与 `record_key` 零复用且旧 DEK 降级 `decrypt_only`；锁定态重建不解密即通过完整性校验且仅写不透明存根、零泄漏密文关系；清 Keychain 后凭 Recovery Key 100% 恢复；明文升级绝密后重建新库零明文且输出残留风险告警。
* **必须执行的测试**：`pytest tests/unit/test_security_and_crypto.py` 及全量回归（7/7 专项通过、286/286 全量通过，日志：`logs/tests/task_3_4_check.log`、`logs/tests/task_3_4_p0_fix_check.log`）。
* **失败处理**：任何 AAD 绕过、明文泄漏、密钥复用或恢复失败均属 P0，必须彻底修复后复测。

### `[x]` Task 3.5 — Phase 3 `Memory Evaluation`（Eval-3/4/5 内核确定性全量锁）
* **开发目标**：构建 `eval_phase3.json`（v1.0.0，≥120 节点、≥4 舱、9 类内核门禁每类 ≥15 条断言、总计 ≥135 条），锁死内核级 5 项零容忍确定性不变量为 **100%**（接口同权测试归 Phase 4.5/4.6）。
* **前置依赖**：`3.4`。
* **允许修改的文件或模块**：`tests/fixtures/eval_phase3.json`、`tests/eval_suite/test_eval_phase3.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、`synapse_core/storage/`、正式 `Memory-Vault/`。
* **具体交付物**：`tests/fixtures/eval_phase3.json`（v1.0.0，seed=20261211，128 节点、5 舱 + `Core Self`、9 类门禁 × 16 条 = 144 条断言）、`tests/eval_suite/test_eval_phase3.py` 及独立验收日志 `logs/tests/task_3_5_check.log`（`SYNAPSE-HO-20261215-T3.5-DONE-01`）。
* **验收标准**：内核级 Isolation & ACL = 100%（48/48）、Versioning/Candidate/Override = 100%（32/32）、Trust Integrity = 100%（32/32）、Provenance = 100%（16/16）、Correction/Locked Rebuild/Recovery Drill = 100%（16/16），总计 144/144 = 100.0%，且 Eval-1/2 全绿。
* **必须执行的测试**：`pytest tests/unit/ tests/eval_suite/`（6/6 Eval-3 专项通过、294/294 全量通过，日志：`logs/tests/task_3_5_check.log`）。
* **失败处理**：任一零容忍指标 < 100% 必须退回修复内核，严禁降低标准。

---

## Phase 4：检索、MCP Server、Python SDK

### `[x]` Task 4.1 — 离线多语种向量引擎（双模型热切换）与异步 `embedding_jobs` 队列
* **开发目标**：实现可插拔离线 ONNX Embedding 封装（支持量化 `BGE-M3` 约 550MB 与轻量多语种约 120MB 热切换，记录 `model_gen_id`，严格禁止 CLI 短命令冷加载模型）、`sqlite-vec` 向量表及后台异步微批 `embedding_jobs` Worker（`vault_secret` 绝对跳过明文向量化）。
* **前置依赖**：`3.5`。
* **允许修改的文件或模块**：`pyproject.toml`、`synapse_core/storage/embedder.py`、`synapse_core/consolidation/embed_worker.py`、`tests/unit/test_embedder_queue.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/storage/embedder.py`（双模型注册表、严格离线延迟加载 `OnnxEmbeddingProvider`、`HotSwappableEmbedder`、基于 `apsw` + 原生 `sqlite-vec` `vec0` 的 `SqliteVecStore`）、`synapse_core/consolidation/embed_worker.py`（非阻塞异步微批 `AsyncEmbeddingWorker`）、`tests/unit/test_embedder_queue.py` 与验收日志 `logs/tests/task_4_1_check.log`（`SYNAPSE-HO-20261215-T4.1-DONE-01`）。
* **验收标准**：主写入路径不等待向量推理即返回；`vault_secret` 向量表 0 记录；切换 `model_gen_id` 可触发队列重刷。
* **必须执行的测试**：`pytest tests/unit/test_embedder_queue.py` 及全量联测（5/5 专项通过、299/299 全量通过，日志：`logs/tests/task_4_1_check.log`）。
* **失败处理**：如 ONNX/sqlite-vec 本机依赖异常，如实记录并按 Task 1.1 环境方案处理。

### `[x]` Task 4.2 — 四段式混合检索、受控图扩散与相关度截断门限 $\theta$
* **开发目标**：实现四段式混合检索（Stage 1 `CallerGuard` 硬过滤 $\rightarrow$ Stage 2 双通道加权 RRF $s_{\text{rrf}} \in [0, 1]$ [固定 $k=60$、1-based 排名、$w_{\text{lex}}+w_{\text{vec}}=1$、$\text{RRF}_{\max}=1/(k+1)$] $\rightarrow$ Stage 3 四类强边 1～2 跳受控图加分 $g_{\text{graph}} \in [0, G_{\max}]$ 与 ACT-R 保留率 $R_{\text{actr}} \in [R_{\min}, 1.0]$ 合成截断 $s_{\text{hyb}} = \operatorname{clip}((s_{\text{rrf}}+g_{\text{graph}})\cdot R_{\text{actr}}, 0, 1)$，严禁按单查询动态 Min-Max 归一化 $\rightarrow$ Stage 4 排序后/截断前应用 `theta_hybrid` 过滤、特例置顶+默认折叠呈现、非槽位 `<0.05` 同分温和裁决、强制认知标签输出），并在独立标定集 `tests/fixtures/theta_calibration.json` 上标定并锁定固定版本配置（绑定 `scoring_config_version`、`model_gen_id` 与 `dataset_version`，严禁接触测试集）。
* **前置依赖**：`4.1`。
* **允许修改的文件或模块**：`synapse_core/retrieval/hybrid_search.py`、`synapse_core/retrieval/spreading_activation.py`、`synapse_core/retrieval/evidence_formatter.py`、`tests/unit/test_hybrid_retrieval.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/journal.py`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/retrieval/spreading_activation.py`（191 行，最长 74 行）、`synapse_core/retrieval/evidence_formatter.py`（353 行，最长 84 行）、`synapse_core/retrieval/hybrid_search.py`（804 行，最长 85 行）、`tests/unit/test_hybrid_retrieval.py` 与验收日志 `logs/tests/task_4_2_check.log`、`logs/tests/task_4_2_p1_fix_check.log`（`SYNAPSE-HO-20261221-T4.2-P1FIX-02`）。
* **验收标准**：门限 $\theta$ 有效过滤库外无关负样本；高相关 `inferred` 不被低相关 `verified` 压死；同槽位特例与默认态并行规范呈现；结果必带认知标签。
* **必须执行的测试**：`pytest tests/unit/test_hybrid_retrieval.py` 及全量联测（6/6 专项通过、305/305 全量通过，日志：`logs/tests/task_4_2_check.log`、`logs/tests/task_4_2_p1_fix_check.log`）。
* **失败处理**：校准 RRF 权重与门限 $\theta$ 后复测。

### `[x]` Task 4.3 — 会话核心摘要（`Context Digest`）与负反馈纠偏闭环
* **开发目标**：实现按 Token 预算的 `memory_digest`（含 Phase 4.3 被动开场 `context_triggers` 匹配，绝不泄密与越权）以及 `memory_feedback`（采纳写入 `audit/feedback.jsonl` 强化 LTP / `wrong` 写入 `audit/state_events.jsonl` 立即止损退出常规召回）。
* **前置依赖**：`4.2`。
* **允许修改的文件或模块**：`synapse_core/retrieval/digest_builder.py`、`synapse_core/kernel/feedback.py`、`tests/unit/test_digest_and_feedback.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/crypto.py`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/retrieval/digest_builder.py`（646 行，最长 68 行）、`synapse_core/kernel/feedback.py`（329 行，最长 66 行）、`tests/unit/test_digest_and_feedback.py` 与验收日志 `logs/tests/task_4_3_check.log`（`SYNAPSE-HO-20261221-T4.3-DONE-01`；前置向量库物理隔离微补丁见 `f8722ee`）。
* **验收标准**：摘要严格不超预算且零泄露封存/越权数据；负反馈止损 100% 即刻生效且经 `rebuild-index` 后持久保持。
* **必须执行的测试**：`pytest tests/unit/test_digest_and_feedback.py` 及全量联测（6/6 专项通过、312/312 全量通过零 `SIGBUS`，日志：`logs/tests/task_4_3_check.log`）。
* **失败处理**：修复预算截断或日志重放逻辑后复测。

### `[x]` Task 4.4 — Python Native SDK 与本地安全 REST API
* **开发目标**：封装 `MemoryOS.open(vault_path, caller_token=...)` SDK；基于 Starlette/Uvicorn 实现仅监听 `127.0.0.1`、强制 `Host` 白名单（防 DNS Rebinding）、禁用通配 CORS、强制 Bearer Token 服务端签发 `VerifiedCaller` 的本地 REST API。
* **前置依赖**：`4.3`。
* **允许修改的文件或模块**：`pyproject.toml`、`synapse_core/interfaces/sdk.py`、`synapse_core/interfaces/rest_api.py`、`tests/unit/test_sdk_and_rest.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、正式 `Memory-Vault/`。
* **具体交付物**：`pyproject.toml`（实装 `starlette 1.11.2`/`uvicorn 0.58.0`/`httpx 0.29.0`）、`synapse_core/interfaces/sdk.py`（531 行，最长 49 行）、`synapse_core/interfaces/rest_api.py`（713 行，最长 73 行）、`tests/unit/test_sdk_and_rest.py` 与验收日志 `logs/tests/task_4_4_check.log`（`SYNAPSE-HO-20261221-T4.4-DONE-01`）。
* **验收标准**：非法 `Host` 头、无 Token、伪造请求体权限字段、越权读他舱/`Frozen`/未解锁 `vault_secret` 均返回 401/403。
* **必须执行的测试**：`pytest tests/unit/test_sdk_and_rest.py` 及全量联测（5/5 专项安全攻防与 CLI 零冷加载通过、317/317 全量通过，日志：`logs/tests/task_4_4_check.log`）。
* **失败处理**：逐路由审计中间件覆盖率，杜绝裸接口。

### `[x]` Task 4.5 — 标准 MCP Server（启动绑定 Caller Profile）与外围 Adapter 规范
* **开发目标**：实现标准 MCP Server（启动参数绑定 `--caller-profile`，工具 Schema 严禁暴露权限参数），提供 `memory_digest`/`memory_retain`/`memory_recall`/`memory_feedback`/`memory_inspect_entity`/`memory_doctor` 原语；编写 `adapters/README.md` 与通用 JSONL 只读导入示例；落地 **Eval-4b 接口层同权攻防测试（MCP vs REST vs SDK = 100%）**。
* **前置依赖**：`4.4`。
* **允许修改的文件或模块**：`pyproject.toml`、`synapse_core/interfaces/mcp_server.py`、`adapters/README.md`、`adapters/generic_jsonl_importer.py`、`tests/unit/test_mcp_server.py`、`tests/eval_suite/test_eval_phase4_acl.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、正式 `Memory-Vault/`。
* **具体交付物**：`pyproject.toml`（实装 `mcp 2.4.1`）、`synapse_core/interfaces/mcp_server.py`（802 行，最长 67 行，零 `fault_hook`）、`adapters/README.md`、`adapters/generic_jsonl_importer.py`（215 行，最长 53 行，零 `fault_hook`）、`tests/unit/test_mcp_server.py`、`tests/eval_suite/test_eval_phase4_acl.py` 与验收日志 `logs/tests/task_4_5_check.log`（`SYNAPSE-HO-20261223-T4.5-DONE-01`）。
* **验收标准**：MCP Schema 无提权参数；同一 `CallerProfile` 经 MCP、REST、SDK 访问边界 100% 一致（Eval-4b = 100%）。
* **必须执行的测试**：`pytest tests/unit/test_mcp_server.py tests/eval_suite/test_eval_phase4_acl.py` 及全量联测（8/8 专项与 Eval-4b 100% 同权锁通过、325/325 全量通过零 `SIGBUS`，日志：`logs/tests/task_4_5_check.log`）。
* **失败处理**：修复任一接口权限偏差直至同权攻防 100%。

### `[x]` Task 4.6 — Phase 4 `Memory Evaluation`（Eval-6 检索质量基线与 BGE-M3 真机实测）
* **开发目标**：构建 `eval_phase4.json`（`dataset_version: "1.0.0"`、`schema_version: "2.1.2"`、`random_seed: 20261211`，$N \ge 240$ 节点、`Q_pos >= 80`、`Q_neg >= 40`，与标定集严格隔离）；按 `ARCHITECTURE` 第 5.2 节统一公式与绑定固定 `scoring_config_version` / `dataset_version` 的锁定 `theta` 在本机 Mac 实测 **量化 BGE-M3 (~550MB) vs 轻量多语种 (~120MB)**，回归锁死 Eval-1～4b 全 100%。
* **前置依赖**：`4.5`。
* **允许修改的文件或模块**：`tests/fixtures/eval_phase4.json`、`tests/eval_suite/test_eval_phase4_ir.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、正式 `Memory-Vault/`。
* **具体交付物**：`tests/fixtures/eval_phase4.json`（$N=252$ 节点、`Q_pos=88`、`Q_neg=44`、独立 `Q_near_model=19`，与 `theta_calibration.json` 零重叠）、`tests/eval_suite/test_eval_phase4_ir.py`（597 行，含真实 ONNX 双模型同台对比与无权重 Fail-Closed 保护）及 Apple M1 Pro 真机实测对比日志 `logs/tests/task_4_6_check.log`（`SYNAPSE-HO-20261224-T4.6-DONE-01`；已通过独立审核窗 PASS，项目负责人正式拍板 D-4 默认模型为 `bge-m3-onnx-int8-v1`、保留 `multilingual-e5-small-onnx-int8-v1` 作低内存热切换备选，并批准 Phase 4 封口）。
* **验收标准**：Eval-1～4b 确定性不变量全部 100%；Eval-6 输出完整真实指标表与硬件条件记录。
* **必须执行的测试**：`pytest -v tests/eval_suite/`（33/33 通过，375.01s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（328/328 通过，417.73s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_4_6_check.log`）。
* **失败处理**：如某模型在 Mac 上超时或内存过高，如实输出对比报告交由负责人拍板 D-4。

---

## Phase 5：可视化管理界面（三合一极简白盒 Web Explorer）

### `[x]` Task 5.1 — Explorer 聚合 API 与 Mac 启动脚本
* **开发目标**：实现前端所需的统计总览、冲突/审批队列、实体版本时间线、局部 1～2 跳子图与 `+N 天` 只读衰减推演接口（全部强制经 `CallerGuard`）；编写 `install.command` 与 `start_explorer.command`（仅监听 `127.0.0.1`）。
* **前置依赖**：`4.6`。
* **允许修改的文件或模块**：`synapse_core/interfaces/explorer_api.py`、`install.command`、`start_explorer.command`、`tests/unit/test_explorer_api.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、`synapse_core/storage/`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/interfaces/explorer_api.py`（1,138 行，最长 105 行，零 `fault_hook`）、`install.command`（53 行，+x）、`start_explorer.command`（110 行，+x，强制 `127.0.0.1` 回环护栏）、`tests/unit/test_explorer_api.py`（767 行，6 项测试）与验收日志 `logs/tests/task_5_1_check.log`（`SYNAPSE-HO-20261225-T5.1-DONE-01`；前置存储/Doctor 绝密存根微补丁见 `2c9d940`、`38695b9`）。
* **验收标准**：全部聚合端点符合 Schema、受 `CallerGuard` 保护且 `+N 天` 模拟接口绝对只读。
* **必须执行的测试**：`pytest -v tests/unit/test_security_and_crypto.py tests/unit/test_doctor.py tests/unit/test_explorer_api.py`（25/25 通过，62.04s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（336/336 通过，507.05s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_5_1_check.log`）。
* **失败处理**：修正接口鉴权或只读保证后复测。

### `[x]` Task 5.2 — 视图 1：待审与健康收件箱（Dashboard + Conflict Center + 审批 + Doctor）
* **开发目标**：构建首页健康指标卡、`Memory Doctor` 体检结果展示与冲突/候选规则一键裁决界面。
* **前置依赖**：`5.1`。
* **允许修改的文件或模块**：`web_explorer/index.html`、`web_explorer/styles.css`、`web_explorer/inbox.js`、`tests/fixtures/eval_phase5_ui.json`、`tests/unit/test_explorer_inbox_ui.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、`synapse_core/storage/`、正式 `Memory-Vault/`。
* **具体交付物**：`web_explorer/index.html`（117 行，零 CDN、CSP 护栏、三视图壳 + 视图 2/3 清晰占位）、`web_explorer/styles.css`（511 行）、`web_explorer/inbox.js`（545 行，纯 `textContent` 防 XSS、内存级 Token、`FORBIDDEN_PRIVILEGE_FIELDS` 拦截）、`tests/fixtures/eval_phase5_ui.json`（v1.0.0 / 2.1.2 / seed 20261211，含 6 类 Doctor 缺陷与 3 类待审提案）、`tests/unit/test_explorer_inbox_ui.py`（592 行，含 Node.js 实跑 DOM 与 E2E 裁决落盘）及日志 `logs/tests/task_5_2_check.log`（`SYNAPSE-HO-20261225-T5.2-DONE-01`）。
* **验收标准**：正确渲染合成库 6 项体检与待审项；通过界面/端点完成冲突裁决并落盘正确。
* **必须执行的测试**：`pytest -v tests/unit/test_explorer_inbox_ui.py`（3/3 通过，1.85s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（339/339 通过，472.81s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_5_2_check.log`）。
* **失败处理**：修复前后端字段映射或状态刷新缺陷后复测。

### `[x]` Task 5.3 — 视图 2：六区 Memory Explorer 档案卡与 Entity Timeline 时间线
* **开发目标**：构建按记忆舱/六区/标签筛选的档案卡片（免疫锁、可信度徽章、来源定位、`vault_secret` 脱敏代号）与实体双向版本时间线（支持触发不可变追加式回滚）。
* **前置依赖**：`5.2`。
* **允许修改的文件或模块**：`web_explorer/explorer.js`、`web_explorer/index.html`、`web_explorer/styles.css`、`tests/unit/test_explorer_timeline_ui.py`（另获负责人批准仅删 `tests/unit/test_explorer_inbox_ui.py` L301 过时阶段断言 1 行）。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、`synapse_core/storage/`、`web_explorer/inbox.js`、`tests/fixtures/eval_phase5_ui.json`、正式 `Memory-Vault/`。
* **具体交付物**：`web_explorer/explorer.js`（776 行，最长函数 94 行，`node --check` 通过，纯 `textContent` 防 XSS、内存级 Token、`FORBIDDEN_PRIVILEGE_FIELDS` 拦截）、`web_explorer/index.html`（240 行，视图 2 完整落地 + 视图 3 保持纯占位零 `graph.js`）、`web_explorer/styles.css`（709 行，零 CDN）、`tests/unit/test_explorer_timeline_ui.py`（670 行，3 项测试）与日志 `logs/tests/task_5_3_check.log`（`SYNAPSE-HO-20261225-T5.3-DONE-01`）。
* **验收标准**：查看版本链清晰无环；执行回滚后生成新追加节点且历史 `.md` 哈希不变。
* **必须执行的测试**：`pytest -v tests/unit/test_explorer_inbox_ui.py tests/unit/test_explorer_timeline_ui.py`（6/6 通过，2.90s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（342/342 通过，481.74s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_5_3_check.log`）。
* **失败处理**：排查前端渲染或回滚交互一致性后复测。

### `[x]` Task 5.4 — 视图 3：局部探照灯星图（Local Ego-Graph）与 `+N 天` 遗忘模拟滑块
* **开发目标**：实现围绕选中节点/实体的 1～2 跳局部关系星图与 `+N 天` 衰减模拟滑块（免疫节点带锁恒亮，非免疫节点按实时计算变暗，零修改磁盘文件）。
* **前置依赖**：`5.3`。
* **允许修改的文件或模块**：`web_explorer/graph.js`、`web_explorer/index.html`、`web_explorer/styles.css`、`tests/unit/test_explorer_graph_ui.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/kernel/`、`synapse_core/storage/`、`web_explorer/inbox.js`、`web_explorer/explorer.js`、`tests/fixtures/eval_phase5_ui.json`、正式 `Memory-Vault/`。
* **具体交付物**：`web_explorer/graph.js`（770 行，最长函数 107 行，`node --check` 通过，纯本地 `createElementNS` SVG + `textContent` 防 XSS、内存级 Token、`hops ∈ {1, 2}` 与 `[0, 36500]` 护栏、`FORBIDDEN_PRIVILEGE_FIELDS` 拦截）、`web_explorer/index.html`（364 行，三视图全部落地）、`web_explorer/styles.css`（918 行，零 CDN）、`tests/unit/test_explorer_graph_ui.py`（804 行，3 项测试）与日志 `logs/tests/task_5_4_check.log`（`SYNAPSE-HO-20261225-T5.4-DONE-01`）。
* **验收标准**：局部子图严格限制 1～2 跳且受 `CallerGuard` 过滤；模拟滑块前后临时 Vault 文件 SHA256 100% 未变更。
* **必须执行的测试**：`pytest -v tests/unit/test_explorer_inbox_ui.py tests/unit/test_explorer_timeline_ui.py tests/unit/test_explorer_graph_ui.py`（9/9 通过，3.98s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（345/345 通过，488.31s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_5_4_check.log`）。
* **失败处理**：修补子图裁剪上限或只读保证后复测。

### `[x]` Task 5.5 — Phase 5 万级规模性能压测与端到端回归验收
* **开发目标**：在 `tmp_path` 按固定种子 `random_seed: 20261211` 生成 $N = 10,000$ 条合成记忆（多舱、多版本、中英混合），在 $\ge 100$ 条固定热查询上实测 FTS5 分页检索、1～2 跳子图查询、`Memory Doctor` 与 `rebuild-index` 耗时并跑全量回归评测。
* **前置依赖**：`5.4`。
* **允许修改的文件或模块**：`tests/eval_suite/test_scale_perf.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、正式 `Memory-Vault/`。
* **具体交付物**：`tests/eval_suite/test_scale_perf.py`（923 行，4 项压测，固定 `random_seed=20261211` 生成 $N=10,000$ 真实合法节点含 5 舱 + `core_self` + 500 条 3 版本链 + 2,200 条四类强边 + 20 份 `vault_secret` 加密信封）与 Apple M1 Pro 实测报告 `logs/tests/task_5_5_check.log`（`SYNAPSE-HO-20261225-T5.5-DONE-01`；`rebuild-index` 冷 24.99s/复建 26.51s、`Memory Doctor` 冷 17.94s/热 18.52s 零错、FTS5 直查 P95 1.55ms、`MemoryKernel.search_lexical` P95 2.57ms、1～2 跳星图 P95 4.68ms、Explorer `/nodes` 分页 P95 130.73ms、`+90d` 衰减抽样 P95 120.63～138.01ms、峰值 RSS 124.12 MiB，零改动 `synapse_core/`）。
* **验收标准**：万级节点下无崩溃/锁死，输出可复现冷/热 P95 指标，Eval-1～6 全绿。
* **必须执行的测试**：`pytest -vs tests/eval_suite/test_scale_perf.py`（4/4 通过，138.46s）、`pytest -v tests/eval_suite/`（37/37 通过，524.31s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（349/349 通过，641.14s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_5_5_check.log`）。
* **失败处理**：优化 SQLite 索引或分页查询并重跑压测。

---

## Phase 6：智能记忆、整合与高级能力

### `[x]` Task 6.1 — 慢通道睡眠整理协议（`Sleep Consolidation`）
* **开发目标**：实现无内置 API Key 的宿主驱动睡眠整理协议（`memory_sleep_prepare` / `memory_sleep_commit`），将未整理经历簇提炼为带 `DERIVED_FROM` 溯源边的 `summary`/`procedural` 节点；`Strict` 舱产出强制为 `candidate` 待人工批准。
* **前置依赖**：`5.5`。
* **允许修改的文件或模块**：`synapse_core/consolidation/sleep_protocol.py`、`synapse_core/interfaces/mcp_server.py`、`tests/unit/test_sleep_consolidation.py`（另获预授权在 `tests/unit/test_mcp_server.py` L166–L176 同步 2 行新增工具名）。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/crypto.py`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/consolidation/sleep_protocol.py`（725 行，最长函数 100 行，零 `fault_hook`，AST 核验零外部网络/LLM SDK 依赖）、`synapse_core/interfaces/mcp_server.py`（918 行，暴露 8 项严 Schema 零提权 MCP 工具并保持 CLI 短命令零冷加载）、`tests/unit/test_sleep_consolidation.py`（883 行，4 项单测与 MCP 端到端攻防）与日志 `logs/tests/task_6_1_check.log`（`SYNAPSE-HO-20261225-T6.1-DONE-01`）。
* **验收标准**：`Strict` 舱任何睡眠生成规则未批准绝不生效；所有整理节点 100% 含 `DERIVED_FROM` 出边且落盘于 YAML `relations[]`。
* **必须执行的测试**：`pytest -v tests/unit/test_sleep_consolidation.py tests/unit/test_mcp_server.py tests/eval_suite/test_eval_phase4_acl.py`（12/12 通过，52.21s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（353/353 通过，635.99s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_6_1_check.log`）。
* **失败处理**：补齐门禁与溯源边持久化校验后复测。

### `[x]` Task 6.2 — 生涯封存升维器（`Career Distiller`）与反泛化护栏
* **开发目标**：实现封存前跨生涯提炼流程：强拦截所有绑定具体实体（`entity_ref != null`）的领域细节，仅允许抽象方法论作为 `candidate` 提名至 `Core Self`（标注跨舱印证计数），人工确认后转正并完成原舱原地 `frozen` 封存。
* **前置依赖**：`6.1`。
* **允许修改的文件或模块**：`synapse_core/consolidation/career_distiller.py`、`tests/unit/test_career_distiller.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、`synapse_core/storage/`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/consolidation/career_distiller.py`（822 行，最长函数 `nominate_core_self` 105 行，零 `fault_hook`，AST 验证零 LLM/网络 SDK 依赖，内置反泛化硬护栏与 D-2 原地逻辑封存闭环）、`tests/unit/test_career_distiller.py`（702 行，4 项单测）与日志 `logs/tests/task_6_2_check.log`（`SYNAPSE-HO-20261225-T6.2-DONE-01`）。
* **验收标准**：绑定实体记录 100% 被阻断于 `Core Self` 外；原地封存后 `capsule.yaml` 更新为 `frozen`、常规召回 0 条且 `frozen_capsules/` 保持空置。
* **必须执行的测试**：`pytest -v tests/unit/test_career_distiller.py`（4/4 通过，1.09s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（357/357 通过，628.57s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_6_2_check.log`）。
* **失败处理**：收紧反泛化过滤规则并复测。

### `[x]` Task 6.3 — 多宿主并发协同与跨代向量无损重刷演练
* **开发目标**：验证多 Caller（如执行端 + 审查端）通过 `vault.lock` 并发安全读写同一临时 Vault；实现切换新 `model_gen_id` 一键无损重刷派生向量索引。
* **前置依赖**：`6.2`。
* **允许修改的文件或模块**：`synapse_core/consolidation/model_migrator.py`、`tests/eval_suite/test_multi_agent_and_migration.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/consolidation/model_migrator.py`（393 行，最长函数 `migrate` 58 行，零 `fault_hook`，强制 `CallerGuard` `*` + `allow_write` 鉴权，仅在 `vault.lock` 内串行切代重排、推理排空全程锁外执行，零重库顶层导入）、`tests/eval_suite/test_multi_agent_and_migration.py`（1,288 行，4 项 `spawn` 多进程并发与 384d↔1024d 双向无损重刷测试）与日志 `logs/tests/task_6_3_check.log`（`SYNAPSE-HO-20261225-T6.3-DONE-01`）。
* **验收标准**：并发写入零死锁与零非法双后继；跨代重刷向量期间全部权威文件 SHA256 0 改动。
* **必须执行的测试**：`pytest -v tests/eval_suite/test_multi_agent_and_migration.py`（4/4 通过，5.43s；连跑 3 轮全绿 + 30 轮双读者 1,222 次并发零错）、`pytest -v tests/eval_suite/`（41/41 通过，500.15s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（361/361 通过，623.36s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_6_3_check.log`）。
* **失败处理**：优化锁退避与模型切换事务边界后复测。

### `[x]` Task 6.4 — 贾维斯演进预留契约验证（多模态信封 & 触发冷却模拟）
* **开发目标**：实现 `modalities` 附件指纹完整性校验与 `context_triggers`（意图/关键词 + `cooldown_sec` + `quiet_hours` + `max_daily_fires`）纯逻辑模拟评估器（不开启真实系统弹窗）。
* **前置依赖**：`6.3`。
* **允许修改的文件或模块**：`synapse_core/retrieval/trigger_matcher.py`、`tests/unit/test_jarvis_contracts.py`。
* **禁止修改的模块**：`docs/ARCHITECTURE_v2.1.md`、正式 `Memory-Vault/`。
* **具体交付物**：`synapse_core/retrieval/trigger_matcher.py`（801 行，最长函数 `evaluate` 94 行、`verify_attachment` 66 行，零 `fault_hook`，零弹窗/推送/网络/ML 依赖；含多模态附件路径安全+指纹校验器与 `CallerGuard` 保护的纯逻辑触发冷却/免打扰/日上限模拟器）、`tests/unit/test_jarvis_contracts.py`（960 行，4 项单测）与日志 `logs/tests/task_6_4_check.log`（`SYNAPSE-HO-20261226-T6.4-DONE-01`）。
* **验收标准**：冷却/免打扰/日上限 100% 抑噪；附件篡改被 `doctor` 精准检出；全套 Eval 保持通过。
* **必须执行的测试**：`pytest -v tests/unit/test_jarvis_contracts.py`（4/4 通过，3.46s）、`pytest -v tests/eval_suite/`（41/41 通过，543.98s）及全量联测 `pytest -q tests/unit/ tests/eval_suite/`（365/365 通过，658.68s，零跳过、零 `SIGBUS`，日志：`logs/tests/task_6_4_check.log`）。
* **失败处理**：修正时间窗/频控状态逻辑后复测。

---

## v2.1.2 核心功能零删减映射核对表
* 权威数据源三层分类（可读/加密/派生）& 锁定态/解锁态重建分离 $\rightarrow$ `1.3`、`1.6`、`3.4`
* 不可变追加版本模型（单写入者 + `state_events.jsonl` 链式防分叉与后继隔离传播 + `RESOLVE_CONFLICT` + `last_processed_event_*` 处理游标 + `ever_activated` 历史事实与触发器护栏分层） $\rightarrow$ `1.2`、`1.4`、`1.5`、`2.1`、`3.3`
* 5 个正交部分唯一索引 & 表 A/B 完整合法组合校验（含 `vault_secret` 锁定态存根豁免） $\rightarrow$ `1.2`、`1.4`、`3.1`、`3.2`
* 7 步持久化协议（含 `tx_journal`/`state_events` 首次建父目录 `fsync` & macOS `F_FULLFSYNC` 待验证）& `vault.lock` $\rightarrow$ `1.3`、`2.1`、`2.2`
* 显式三层应用服务（`StorageRepository` $\rightarrow$ `TransactionalStore` $\rightarrow$ `MemoryKernel`，无通用动态 Hook） $\rightarrow$ `1.5`、`2.1`、`3.3`
* `vault_secret`（最小暴露封闭明文白名单 + Per-Record HKDF-SHA256 + AES-GCM + AAD + 单次 `record_key` + `2^24` 自定义轮换阈值 + 全路径 `post-restore-rotate` 恢复纪律 + D-3 方案 2 + 逻辑净化告警 + Keychain/Recovery Key） $\rightarrow$ `2.5`、`3.4`
* `CallerGuard` 跨进程信任边界（REST Host/CORS/Token + MCP 启动绑定无提权参数） $\rightarrow$ `3.4`、`4.4`、`4.5`
* 原地逻辑封存（D-2，`frozen_capsules/` 保持遗留空占位）& `Career Distiller` 反泛化 $\rightarrow$ `3.1`、`6.2`
* FTS5 支持分隔符集合无冲突型号规范化（`_ -> __` 转义 + 语境 `x` + `fts_model_exact` + `__seg__` + 5 组对抗测试）vs `trigram` 7 类 7 项实测 $\rightarrow$ `1.4`、`4.2`
* 双向量模型可热切换（D-4 延后至 Task 4.6 本机实测选型） $\rightarrow$ `4.1`、`4.6`
* 三合一白盒 Web Explorer & 万级规模压测 $\rightarrow$ `5.1`～`5.5`
* `Memory Evaluation` 严格二分（确定性 100% 门禁 + 固定全局 $s_{\text{lex}}$/$s_{\text{hyb}}$ 公式、禁单查询动态归一化、配置与 `dataset_version` 绑定锁 `theta`、合成数据零污染） $\rightarrow$ `1.4`、`1.6`、`2.5`、`3.5`、`4.5`、`4.6`、`5.5`
