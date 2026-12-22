# G5.3A 性能、缓存、上下文与成本测量基线设计卡

状态：设计卡已冻结，G5.3A 已实现并通过离线验收（审计见
`docs/audit/g53a-performance-cache-context-cost-audit.md`）。
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/design/h-m4-context-compaction-design.md`、
`docs/design/h-m6-harness-metrics-design.md`、
`docs/runtime-v3-contracts/03-events-checkpoint-recovery.md`、
`docs/runtime-v3-contracts/06-context-memory-and-trust.md`。

## 1. 目标与非目标

G5.3A 只解决一个基础问题：让性能、缓存、上下文水位、压缩目标、工具延迟和成本的
测量数据来自**同一套 canonical Run events/plan**，可重复、可比较、缺测语义诚实，
并能在回归时 fail-closed。

本阶段不改变模型探索权，不新增领域 workflow、Kernel task-type 分支、命令解析、
Judge 特判或前端业务分支，也不把离线 fixture 的耗时冒充真实外部模型/网络/靶场
SLO。真实模型和外部平台/网络的性能样本仍属于 G5.4A/B；本阶段为它们建立测量口径。

## 2. DoR 审计发现

1. 现有 `HarnessMetricsReport` 已有 cache、token/cost、active-tools、delegation、memory、
   recovery，但没有 tool latency 字段；`TOOL_STARTED/TOOL_COMPLETED` 的
   `ToolInvocation.started_at/completed_at` 没有被统一投影。
2. 现有 context metrics 只有 prompt token 和高水位相关计数，没有把 prompt 与
   `compaction_watermark_tokens` 的关系、compaction retained target ratio、target overrun
   写入同一个报告；`RunContextCompaction` 也没有保存用于复算目标比例的 token 依据。
3. `metrics-baseline.json` 是 bootstrap release budget；缺少由真实离线 workload 产生的
   measured reference/bounds、缺测场景和 G5.3A 专属门禁。
4. `runtime_v3_metrics_gate.py` 只校验扁平的 10 项 release summary，不覆盖 context
   watermark/compaction 与 tool latency；需要在不破坏原 gate 的前提下增加 G5.3A
   measured baseline 对比。

## 3. 统一指标合同

### 3.1 Tool latency

新增 `HarnessToolLatencyMetrics`，由纯事件投影从 `tool.started` 与
`tool.completed`/`tool.failed` 的 canonical `ToolInvocation` 时间戳计算：

- `samples`：成功配对的 tool invocation 数；
- `failed_samples`：其中结束事件为 `tool.failed` 的数量，仍计入延迟样本；
- `in_flight_samples`：当前快照内已开始但尚无结束事件的 invocation；
- `missing_samples`：缺 action/call/invocation identity、缺开始/结束、时间戳不可解析或
  结束早于开始等不可测量样本；
- `min_ms`、`mean_ms`、`p50_ms`、`p95_ms`、`max_ms`、`total_ms`；
- `slowest_capability_id`。

无任何可测量样本时，除 `samples/in_flight/missing` 等计数与 `total_ms=0` 外，统计值必须为
`None`，不能伪装成 0ms。延迟由真实 `ToolInvocation` 时间戳测量，不使用固定常量冒充。

### 3.2 Context watermark 与 compaction target

`HarnessContextMetrics` 增加：

- `window_tokens`：冻结 TaskSpec 的 model binding 决定的上下文窗口；
- `watermark_tokens`：`compaction_watermark_tokens(window_tokens)` 的安全工作水位；
- `over_watermark_samples`：真实 `prompt_tokens >= watermark` 的模型调用数；
- `max_prompt_to_watermark_ratio`：最大 prompt / watermark（无水位或无样本时为 `None`）；
- `max_compaction_retained_ratio`：已发生 compactions 的最大 retained/watermark 比例；
- `compaction_target_overrun_count`：`target_met=false` 的 compaction 数。

`RunContextCompaction` 增加向后兼容的可选测量字段，旧 `/1` 事件仍可恢复：

- `watermark_tokens`、`target_tokens`；
- `retained_estimated_tokens`；
- `target_met`；
- `overrun_reason`（例如不可拆分最新 pair 的 `unsplittable_minimum_tail`）。

比例由事件中记录的 token 依据计算，不在前端或测试中重新推断。`COMPACTION_TARGET_RATIO`
继续为 `0.25`，即目标为水位的 25%；**不**改成“压缩掉 25%”。

### 3.3 Cache / cost / missing semantics

沿用 `metered_usage` 与 H6.1：

- provider 未报告 cache 字段时，`cache_telemetry_reported=false`，
  `measured_samples` 不增加，cache rate 为 `None`，不能伪造 0%；
- token/cost 只累计 provider 实际返回或平台成本函数给出的值；
- `not_measured` 与真实 0 在报告与 gate 中必须可区分。

## 4. 离线测量 workload

新增 `tests/unit/g53a_metrics_support.py`（只做确定性 offline measurement）和
`tests/unit/test_runtime_v3_g53a_metrics.py`。workload 必须走真实组件：

### 4.1 `steady_context_cost`

- 真实 `AgentKernel -> ToolRuntime -> CapabilityRegistry`；
- 固定 planner model binding 为 900K/1M context profile，使用 1M 物理窗口，watermark 应为
  320,000；
- scripted provider 明确返回 cache/prompt/completion/cost usage；
- 真实 ToolRuntime handler 产生多次工具调用与 `ToolInvocation` 时间戳；
- 至少触发一次 context compaction，并验证报告中的 watermark、target、retained ratio、
  tool latency、token/cost 与 cache 指标来自同一事件快照。

### 4.2 `missing_telemetry`

- provider 不返回 cache 字段；
- tool invocation 缺结束事件或时间戳不可解析；
- 断言 cache/steady rate 与 latency 统计保持 `None`，`missing_samples` 正确增加，
  metric gate 对期望缺测场景记录 `not_measured` 而不是 0。

### 4.3 `compaction_target`

- 使用真实 `plan_context_compaction` 和至少 20 组 action/observation；
- 在 316,800 watermark 触发；
- 验证 `watermark_tokens=316800`、`target_tokens=79200`、
  `retained_estimated_tokens <= target_tokens`、`target_met=true`；
- 另一组单 pair 本身超过 target 的样本必须完整保留并记录
  `overrun_reason=unsplittable_minimum_tail`，不能破坏 action/observation 配对。

### 4.4 `latency_percentiles`

- 使用 canonical `RunEvent`/`Observation` 构造确定性时间戳样本；
- 验证 p50/p95/max、failed、in_flight、missing 的精确结果；
- 结束早于开始的样本计入 missing，不产生负延迟。

## 5. Measured baseline 与回归门

新增 `tests/fixtures/runtime-v3/g53a-metrics-baseline.json`：

- schema：`netsec.runtime_v3_g53a_metrics_baseline/1`；
- `baseline_kind=measured_offline_harness_baseline`；
- 记录三个 workload 的 deterministic expectations；
- 记录由 3 次真实本地测量得到的 latency reference（median/p95/worst-case）与保守
  regression ceilings；
- hard contract 固定：steady-state cache floor `0.90`、compaction retained ratio ceiling
  `0.25`、context missing ceiling `0`、stable-prefix changes ceiling `0`、tool latency
  missing samples ceiling `0`。

新增 `tests/gates/runtime_v3_g53a_gate.py`：

1. 执行 measurement suite，取得三份真实 `HarnessMetricsReport` 与确定性事件证据；
2. 与 baseline 逐项比较：
   - deterministic 计数/token/cost/cache 必须相等或在声明误差内；
   - latency 必须满足样本数和 ceilings，并记录 median/p95/worst-case；
   - 缺测场景必须保持 `None/not_measured`；
   - baseline 不允许放宽 hard contract；
3. 运行 manifest 绑定的 unit/contract tests，拒绝 failed、skip、missing node；
4. 绑定 clean commit 与 `dirty=false`；
5. 输出 `netsec.runtime_v3_g53a_gate/1` 报告。

既有 `tests/gates/runtime_v3_metrics_gate.py` 保留为 RunSummary 级 release budget
检查，G5.3A 不重复实现其逻辑；G5.3A gate 复用其数值容错与 missing 语义，同时增加
context/latency 的 measured baseline 对比。

## 6. 退出条件（DoD）

- `HarnessMetricsReport` 暴露 tool latency 与 context watermark/compaction metrics；
- `RunContextCompaction` 持久化可复算的 target 测量字段，且旧 `/1` 事件可恢复；
- 三个 offline workloads 使用真实 Kernel/ToolRuntime/planner 产出的 canonical events；
- 缺 cache、缺时间戳、缺 context sample 均显示 `None/not_measured`，不伪装为 0；
- baseline 有 measured reference、hard floors/ceilings、回归对比与 fail-closed gate；
- 既有 metrics gate/release gate 不退化，前端 TS 类型与新增报告字段同步（本阶段不要求
  新增可视化面板，最终展示面由 G5.4C 收口）；
- clean commit、完整 release gate、Kali 同提交 G5.3A 门禁和临时产物清理完成。
