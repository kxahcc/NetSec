# NetSec Agent V2 修复与 Runtime / SDK 债务执行清单

日期：2026-11-05

唯一状态源：[台账-20260915-问题总账.md](../台账-20260915-问题总账.md) 附录 D。
本文件负责执行顺序、验收方法和证据入口；每完成一项，先更新台账 D 行，再同步这里的执行备注。

## 0. 本轮执行总清单

| ID | 方向 | 状态 | 已完成 | 仍缺 / 退出条件 | 证据 |
|---|---|---|---|---|---|
| D1 | 输入面来源绑定 | 🟡 | HTML 工件不再把空/＃表单 action 绑到 Host 根页；专项测试、guard、远端部署完成 | 新 run 中 input_points 无跨页错绑；H03 只看真实未判读单元 | `b9319a4e4`、`test_surface_discovery.py` |
| D2 | 覆盖模型改为模型声明驱动 | 🟡 | 固定 class×input 矩阵退出 finish gate；floor 只作探索建议；H01 原始 payload 覆盖降为非阻断读数，新 H07 按模型 applicability 的“终态或带 basis 收窄”阻断 finish；全局台账只消费同一 unit 的最新 disposition；工具搜索按请求能力分层排序，E01 改为 search yield、E06 保留候选精度 | 新 run H07≥0.95；模型仍能发现预置词表外类别；Host finished 后无 model-declared unresolved unit/class；搜索首项命中相关执行能力 | `6fb003cb6`、`007833d0a`、`ab8b021dc`、`541dd2756`、`3b4ffc472`、`test_agent_acceptance_scorecard.py`、`test_obligation_runtime.py`、`test_tool_search_ranking.py` |
| D3 | Judge / ledger 单一真相 | 🟡 | canonical verdict gate；stored XSS、info disclosure evidence shape 修正；Host 终态按 surface 回写 applicability 义务；durable state change 必须 change→rollback→readback，HTTP 200 不再覆盖断言失败；r46 重算 140 total / 110 accepted / 30 pending | 新 run 的 Host state、ledger、report 逐 claim 一致；CSRF/密码类证明无假成功且回滚可验证 | `9cff878e9`、`ab8b021dc`、`test_phase_g_tool_depth.py`、`test_obligation_runtime.py` |
| D4 | 上下文 / 缓存 / 压缩 | 🟡 | LangChain message conversion + trim_messages + tiktoken；删除固定 tail-size 和字符阈值；cache replay 按 terminal call 去重；Host transcript 上限 80K；r46 两次 prefix break 已定位为 64K compaction，Judge 冷点定位为“小固定前缀 + 大动态证据” | 新 run cache ≥85%、prompt median ≤16K、compaction ≤2，且无消息配对错误 | `e712de438`、`6fb003cb6`、`test_sdk_message_window.py`、`test_cache_prefix_replay.py` |
| D5 | 通用 runtime 自研 | ✅ | local `044c2d533` / remote `d2b61569`：lease owner 持久表、LangGraph ToolNode 批处理、LangChain schema 单一转换、旧 CLI fail-closed、tenacity HTTP retry、fanout 自动路径守卫、领域 memory projector 审计均完成 | 新 run 只验证行为，不再承担 runtime 迁移施工；旧模块删除归 M8/P9 最终验收 | `sdk_tool_execution.py`、`provider_tool_schema.py`、`control_plane_runtime_leases`、`test_generic_runtime_debt_does_not_regress.py` |
| D6 | 报告生成与前端等待 | ✅ | Web 改为 report-writer:enqueue，避免数分钟同步请求 | 保持异步任务状态/轮询不回退为同步 | `021810267`、远端 enqueue 延迟 0.076s |
| D7 | r42 业务结果重投影 | ✅ | 报告重生成后 6 confirmed / 5 classes；字段完整；D02/H05/H06 通过重投影 | 新 run 需重新证明，不复用旧 run 结果 | r42 重投影 0.7195 |
| D8 | 完整 run 验收 | ⚪ | 尚未启动新 run | D1–D5 收口后跑一次完整 DVWA；A–K、结果、成本、缓存、证据链同时达标 | 待新 run |

状态规则：✅ 有代码/测试/读数；🟡 代码和定向测试完成、缺新 run 读数；🟠 还有明确实现半项；⚪ 未完成。

## 1. 清理原则

Journey 必须自研的是安全域语义：

- Scope、授权、风险模式与动作门；
- 目标、观察、假设、义务、证据、claim 和 finding；
- 按漏洞类别定义的 evidence standard；
- 两阶段交接与 Host 目标会话边界；
- 安全工具治理、证据审计和可复现结果。

Journey 不应继续自研的是通用 Agent 基础设施：

- 消息转换、token 计数、上下文窗口裁剪与总结；
- provider 多协议适配和 provider retry；
- checkpoint / resume / thread state；
- MCP 协议连接、工具发现和生命周期；
- 跨线程/跨进程互斥；
- 通用 HTTP 重试、线程池与数据库事务。

## 2. 当前已使用成熟组件

| 通用能力 | 现行组件 | 位置 |
| --- | --- | --- |
| 图状态、条件边、持久化 checkpoint | LangGraph + SQLite/Postgres checkpointer | `services/agent-framework`、`app.py` |
| provider 协议、fallback、SDK retry | LiteLLM（`num_retries`） | `agent/llm/litellm_provider.py` |
| MCP client / stdio / HTTP | 官方 `mcp` SDK | `agent/integrations/mcp.py`、external MCP gateway |
| 消息转换/token 计数/消息窗口 | LangChain Core `convert_to_messages`、`trim_messages`、tiktoken | 新增 `sdk_message_window.py` |
| SQL 持久化 | SQLAlchemy / PostgreSQL | `sql_store.py` |
| PostgreSQL 分布式 claim 互斥 | PostgreSQL advisory lock；无 SQL 引擎时回退 `filelock` | `app_helpers._engagement_claim_lock` |
| 并行执行 | 标准 `ThreadPoolExecutor` | worker daemon |

## 3. 本次已经清掉的通用自研

### 3.1 Host transcript 字符阈值压缩

删除：

- `transcript_max_chars` 的字符阈值判断；
- `keep_recent_messages` 的自写倒序扫描；
- 以字符数决定保留窗口的做法。

替换为：

- LangChain `trim_messages(strategy="last")`；
- LangChain message conversion；
- tiktoken token 计数；
- Journey 仍负责生成安全域摘要 `decision_trace / tool_trace / failed_attempts`。

### 3.2 Worker 历史按固定 tail size 尝试

删除：

- `_COMPACTION_TAIL_SIZES = (2, 4, 6, 10, 0)`；
- `_turn_aligned_tail_start()`；
- 按固定消息条数轮询的裁剪方式。

替换为：

- LangChain token-budgeted suffix trimming；
- 保留一半可用窗口作为增长空间，避免下一轮立即再次压缩；
- Journey 仅保留领域摘要和 tool-envelope 回读提示。

### 3.3 进程内 claim 锁

原实现只有 `threading.Lock`，多进程同主机部署时仍可同时执行 `snapshot -> lease -> event`。

现为：

- PostgreSQL 后端使用 `pg_advisory_lock` / `pg_advisory_unlock`，跨主机共享数据库时同样有效；
- 非 PostgreSQL / 内存 / SQLite 测试后端回退 `filelock.FileLock`；
- 锁文件按 engagement id 哈希隔离；
- API 和租约状态机不变。

任务 lease owner 的持久状态仍是事件投影；advisory lock 只保证同一时刻只有一个 claim 临界区，后续仍应把 lease owner 落成可查询表以支持更强的审计与故障恢复。

### 3.4 前端同步等待报告生成

报告生成可串行处理项目和各 mission 的结果/审计报告，HTTP 请求会保持数分钟。

Web 已改用异步 enqueue；同步 `report-writer:run` 仅保留给 CLI/维护脚本。

## 4. 仍需迁移的通用债务

| 优先级 | 债务 | 当前风险 | 目标 |
| --- | --- | --- | --- |
| P0 | 任务租约 owner 仍主要从事件投影读取 | claim 临界区已由数据库 advisory lock 串行化；owner 本身仍不是独立表 | 引入 runtime lease/owner 表，`FOR UPDATE SKIP LOCKED` 或等价原子 claim |
| P1 | 通用 tool-loop 完全手写 | provider 协议、并行、重试、限流和取消各自维护 | 用 LangChain `ToolNode` / tool-call middleware 承接通用循环，Journey 只实现 Gateway 与安全策略 |
| P1 | 通用工具 schema 手写转换 | 不同 provider 的 function schema、严格模式可能漂移 | 统一生成 LangChain `StructuredTool` / JSON Schema，再适配 provider |
| P1 | 旧 `agent.core.orchestrator` 仍服务 CLI/Workbench | 两套 Agent 主循环长期并存，修复不会自动共享 | 将 CLI/Workbench 迁到 V2 worker 或明确隔离并停止扩展 |
| P2 | worker pool 的 HTTP retry 手写 | backoff、Retry-After、连接重试规则独立维护 | 使用成熟重试组件或 provider SDK，仅保留取消语义包装 |
| P2 | subagent 生命周期和 fanout 部分手写 | 任务身份与 Host 会话绑定复杂 | 评估 LangGraph `Send` / Command primitive，保留安全域分派策略 |
| P2 | 多个领域-specific compaction/fold helper | 可读性差，但不属于通用窗口管理 | 合并为领域 memory projector，避免继续扩散到 provider/history 层 |

## 5. 防线

新增守卫 `tests/guard/test_generic_runtime_debt_does_not_regress.py`：

- Host/worker 消息窗口必须使用 LangChain SDK；
- 禁止恢复固定 tail-size 的通用压缩循环；
- claim 排除必须使用跨进程锁；
- provider retry 必须留在 LiteLLM；
- `services/` 不得导入旧 `agent.core.orchestrator`。

## 6. 判定标准

通用能力迁移不能只看“少了几行代码”，必须满足：

1. 功能契约和领域不变量不下降；
2. AI/tool 消息配对、cancel、lease、idempotency 有回归；
3. context/cache 读数由事件流测量，不以框架使用本身作为成功；
4. 领域安全逻辑仍可独立审计，不被框架隐式行为吞掉。


## 7. D5 收口明细（2026-11-05）

| ID | 状态 | 代码/证据 | 删除清单 | 退出条件 |
|---|---|---|---|---|
| D5.1 | ✅ | `control_plane_runtime_leases` + Snapshot overlay；InMemory/SQLite/PostgreSQL 同接口；heartbeat/release/cancel 持久化 | 仅靠事件投影判断 active lease | 33 个 lease/authority/SQL 定向测试通过 |
| D5.2 | ✅ | LangGraph `StateGraph(MessagesState)` + `ToolNode` 执行工具批处理；Gateway/scope/risk/evidence 留在 Journey | worker 内手写 `ThreadPoolExecutor` 批处理 | ToolNode 并发与配对测试、parallel/tool handoff 33 passed |
| D5.3 | ✅ | `agent/core/provider_tool_schema.py` 统一调用 `convert_to_openai_tool`；registry/MCP/Host adapter 共用 | 三处手写 provider function schema | schema/registry/MCP 7 passed；guard 禁止回退 |
| D5.4 | ✅ | `agent.cli` 的 run/start/present/workbench/runs resume 默认 fail-closed；显式离线开关才可执行 | 旧 runtime 作为默认产品入口 | CLI 定向 5 passed；产品 services 无 orchestrator import guard |
| D5.5 | ✅ | worker-pool HTTP 使用 tenacity `Retrying`；保留 cancellation、Retry-After、4xx 不重试 | 自写 while/backoff retry 主体 | g50/Retry-After 5 passed |
| D5.6 | ✅ | 自动服务路径无 `spawn_subagent_fanout` 调用；未知类映射 generalist；模型 spawn 仍是主路径 | 平台类别 fanout 自动执行 | AST guard + unknown profile 测试通过；端到端回流归 D8/M5 |
| D5.7 | ✅ | 通用窗口在 SDK；Host/context 仅保留领域 memory projector、证据压缩和 typed state fold | provider/history 通用裁剪循环 | 现有 LangChain window guard 通过 |

判定：D5 的“迁移施工”已经收口。`agent.core.orchestrator` 源码与兼容读模型仍在，但它们已不是默认执行入口；最终物理删除仍由 M8/P9 在 M9 验收后完成，不能再把“源码还在”误写成“活动 runtime 未退役”。

