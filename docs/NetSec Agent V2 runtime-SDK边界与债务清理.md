# NetSec Agent V2 Runtime / SDK 边界与通用债务清理

日期：2026-11-04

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
