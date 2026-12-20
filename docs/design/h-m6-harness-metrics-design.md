# H6.1 Harness 指标、阈值门与回归报告设计

状态：R1 Harness 实施的模块级设计合同。  
权威输入：`最终改进方案.md`、`agent-harness-blueprint.md`、`r0-design-decisions.md`
D-04/D-05、H-M2/H-M3/H-M4/H-M5 设计合同，以及 Runtime V3 的
`03-events-checkpoint-recovery.md` / `06-context-memory-and-trust.md`。

## 1. 目的与非目标

H6.1 建立统一的 Harness 运行指标，不以新增 workflow、任务特判或模型可见规则来“改善指标”。
指标只回答六个问题：

1. **cache**：provider 真实回报的缓存命中是否达到稳态 90% 门槛；
2. **context**：每个 AgentInstance 的稳定前缀、历史/观察/证据指针与压缩代际是否稳定；
3. **active tools**：模型每轮实际看到的工具数量与工具面变化是否可解释；
4. **delegation quality**：委派请求、终态、证据产出、未决缺口和错误合同是否有客观统计；
5. **memory isolation**：模型召回的记忆层与 scope 是否存在越界；
6. **recovery**：重启/恢复是否发生、是否有 pending action 重放、清理终态是否诚实。

非目标：不以指标改变模型决策权；不把指标放进模型上下文；不通过静态解析命令或文案推断质量；
不为某个靶场、benchmark、DVWA 或题型建立专用指标分支。指标是 canonical events 的投影，不是
新的执行状态机，也不是第二套真相。

## 2. 唯一数据源与采样边界

`RuntimeV3ViewModelProjector.project()` 在同一个 `projection_snapshot` 中读取一次
`task + run_row + ordered events`，由纯函数 `project_harness_metrics(events, task)` 生成
`HarnessMetricsReport`，并挂到 `RunViewModel.harness_metrics`。不额外读取模型对象、UI 状态或数据库。

### 2.1 真实上下文样本

AgentKernel 在完成某一轮 `ModelVisibleContext` 构造后，由
`harness_context.build_context_metric_sample()` 生成绑定该模型调用的
`HarnessContextSample`，只保留计数、代际与哈希：

- `agent_instance_id`、`context_generation`；
- `stable_prefix_sha256`；
- `history_entry_count`、`recent_observation_count`、`evidence_pointer_count`；
- `active_tool_count`、`resident_tool_count`、`active_tool_surface_sha256`、`allowed_action_count`；
- `memory_recall_count` 与四个 MemoryLayer 的计数、`memory_scope_violation_count`。

该样本写入对应的 `model.decision` 事件 payload 的 `context_sample`，不进入
`ModelVisibleContext`、system prompt 或模型工具 schema。样本不包含目标正文、工具输出、memory 文本、
`memory_id`、`evidence_id` 或内部 scope key。

### 2.2 Provider cache 真实性

`metered_usage()` 对 provider 返回的原始 usage 设置
`cache_telemetry_reported`：只有 provider 实际返回 cache hit/miss 字段才标记为已采集。
缺少 cache 遥测时不伪造 0% 命中；报告中记为 `not_measured`，并计入
`cache.missing_telemetry_samples`。已采集样本的 prompt/cached token 分别记录在
`cache.measured_prompt_tokens` 与 `cache.measured_cached_prompt_tokens`，用于跨 Run
按真实已采集 token 加权计算累计命中率，不能让缺测调用的 prompt 体积稀释已知命中率。

稳态样本定义为：同一 AgentInstance 的首次 provider 调用是 cold start；其后的、带可用 cache
遥测的 provider 调用进入 steady-state 聚合。`ModelVisibleContext` 没有发起 provider 调用的缓存复用
（例如 native batch 的后续动作）不算新的 cache 样本。

### 2.3 Delegation / memory / recovery 事实

- delegation 从 `model.decision`、`action.rejected` 与 `observation.recorded` 中
  `source_capability=delegation` / `delegation_*` 事实投影；不根据 summary 文字猜测状态。
- memory isolation 从真实 recall 的 raw memory record 计算 `scope_key` 是否属于当前任务允许的
  instance/session/project scope；Global Knowledge 仅允许显式启用，默认召回即计为越界。
- recovery 从 `run.resumed`、`recovery_required` 观察、以及工具 `tool.started` 的动作身份计算；
  若某个 pending action 在恢复观察之后再次出现同名 `action_id` 的 `tool.started`，计为
  `replayed_pending_action_count`。恢复事件 producer 写入通用 `recovery_kind`，不解析自然语言。

## 3. 合同与模块边界

`packages/contracts/netsec_runtime_v3_contracts/harness_metrics_contracts.py` 定义
`netsec.runtime_v3_harness_metrics/1` 与 `netsec.runtime_v3_harness_context/1`：

| 合同 | 内容 |
| --- | --- |
| `HarnessMetricsReport` | status、六组指标与 gates；status 由 gates 推导，不能与 gates 矛盾 |
| `HarnessModelUsageMetrics` | 原有 RunSummary 的 model/token/cost 兼容字段的唯一投影来源 |
| `HarnessCacheMetrics` | total/measured/missing、cold start、steady-state token 与命中率 |
| `HarnessContextMetrics` | 样本完整性、stable prefix 变化、compaction、context generation 与 prompt 水位 |
| `HarnessActiveToolMetrics` | 活跃/常驻工具数量、控制动作数量、工具面变化 |
| `HarnessDelegationMetrics` | 请求/拒绝/outcome、completed/partial 证据产出率、缺口、深度与 token |
| `HarnessMemoryMetrics` | policy mode、跨 Run 是否允许、各层 recall 样本与 scope 越界 |
| `HarnessRecoveryMetrics` | resume、三类恢复、pending 重放与 cleanup-unverified 终态事件 |

运行时模块按职责拆分，禁止重新聚合成巨型文件：

- `harness_context.py`：只负责生成有界 context sample；
- `harness_usage_metrics.py`：provider usage 与 cache 采样；
- `harness_context_metrics.py`：context/active tools/memory 计数；
- `harness_execution_metrics.py`：delegation 与 recovery 计数；
- `harness_metric_utils.py`：数值边界小工具；
- `harness_metrics.py`：事件遍历、gate 与最终报告编排。

每个模块设有机械行数上限；新增指标应归属上述职责模块，不再把逻辑堆回 `kernel.py` 或 `viewmodel.py`。

## 4. 阈值与报告语义

`HarnessMetricGateStatus` 区分 `passed / failed / not_measured / not_applicable`，报告 status 区分
`passed / failed / incomplete`：

- 任何 gate `failed` → report `failed`；
- 无 failed 但有 `not_measured` → report `incomplete`；
- 其余（可含 `not_applicable`）→ report `passed`。

首批 gate 是契约不变量，不是针对当前目标调参：

| gate | 规则 | 缺测行为 |
| --- | --- | --- |
| `steady_state_cache_hit_rate` | 稳态 AgentInstances provider 调用聚合 ≥ 0.90 | 无稳态 cache 样本 → `not_measured` |
| `context_sample_coverage` | 每次真实模型决策都必须携带一条有效且不越界的有界 context sample（覆盖率 = 1.0） | 无样本、malformed 或样本数不等于模型决策数 → `not_measured`，报告不能为 `passed` |
| `stable_prefix_changes` | 同一 AgentInstance 的稳定前缀 hash 变化数 = 0 | 无 context sample → `not_measured` |
| `memory_scope_violations` | 真实 recall 中跨 scope 记录数 = 0 | 无 recall sample → `not_measured` |
| `delegation_result_contract` | 有委派请求时格式错误的结果状态数 = 0 | 无委派请求 → `not_applicable` |
| `recovered_pending_action_replays` | 发生 resume/recovery 时 pending action 重放数 = 0 | 未发生恢复 → `not_applicable` |

`model_usage` 继续为 `RunSummary` 的既有 token/cache/cost 字段提供数据，避免 ViewModel 存在两套聚合口径；
跨 Run 发布预算仍由既有 `tests/gates/runtime_v3_metrics_gate.py` 读取 RunSummary 执行，不在 H6.1 复制一套
workflow 门禁。

## 5. 回归与验收要求

H6.1 离线门必须覆盖：

1. 真实 AgentKernel 产生的 `model.decision` 事件包含 context sample，稳定前缀不变、工具数量可采样，
   冷启动 + 两个稳态调用的 cache 聚合正确，≥90% 时 gate passed；
2. provider 缺少 cache 字段时报告 `None` + `not_measured`，不能把缺失显示为 0%；
3. 稳态命中 80% 时 gate failed，且旧 RunSummary 字段仍由同一 usage 投影兼容；
4. 稳定前缀漂移、工具面激活/变化、跨 scope memory recall 分别可观测并触发对应 gate；
5. delegation completed/partial/blocked/unknown 与证据率、缺口、深度、token 统计准确，未知状态计
   malformed contract gate failed；
6. 真实 pending mutation 重启恢复不重放，同时合成重放 trace 能被检测并使 gate failed；
7. malformed context sample 不破坏 ViewModel，显式计入 `malformed_samples` 并保持 `not_measured`；
8. 部分模型决策缺少 context sample 时，`context_sample_coverage` 必须是 `not_measured` 且整份报告为
   `incomplete`，不能因其余 gate 通过而伪装成 clean pass；
9. 机械行数门、Ruff、compileall、architecture contract 与受影响 Runtime V3 回归全部通过；
10. 不以 live run 调试本阶段实现。
