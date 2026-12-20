# H4.1 AgentInstance 上下文、缓存前缀与 Checkpoint 压缩设计

状态：H4.1 实现基线
Authority: [`agent-harness-blueprint.md`](agent-harness-blueprint.md) 第 7 节、
[`最终改进方案.md`](../../最终改进方案.md)、
[`06-context-memory-and-trust.md`](../runtime-v3-contracts/06-context-memory-and-trust.md)、
[`03-events-checkpoint-recovery.md`](../runtime-v3-contracts/03-events-checkpoint-recovery.md)

## 1. 目标与边界

每个 AgentInstance 拥有独立的确定性上下文，不共享可变对话数组。模型始终看到：

1. 稳定平台/Preset/Role/Task/Scope/Outcome 合同与当前可用工具定义；
2. 可追加的原生 `tool_calls` + 配对 observation 历史；
3. 有界的当前状态尾部，包括 evaluator、证据/产物指针、恢复提示与能力健康。

平台只管理上下文运输、边界、证据身份和恢复，不解析模型命令语义，不给任务类型写固定
工具序列。压缩是执行环境的稀有 checkpoint 行为，不是每轮清历史，也不是另一套状态机。

## 2. 稳定前缀与动态尾部

- `RuntimeV3ContextBuilder.stable_prefix` 由 Task objective/target、授权 scope、OutcomeContract、
  Agent profile、Role/Skills catalog 和 prompt bundle hash 构成；只在任务/配置冻结变化时改变。
- 常驻基础工具、已激活 specialist pack 的 native function schema 由 Provider 原生 `tools`
  通道渲染。Pack 激活/停用保持粘性，正常轮次不改 schema。
- 历史只来自每个 run/AgentInstance 自己的 transcript，投影为原生 assistant `tool_calls` 与
  `role=tool` observation；不发送平台 action JSON、内部 obligation/debt/settlement 字段或
  `observation_id/evidence_id/artifact_id/memory_id`。
- 动态尾部只放当前 step、待处理 evaluator/approval/cleanup 语义、最近证据指针、memory、
  reflection 和 capability health。大输出留在 artifact，历史与尾部只保留有界摘要和 opaque
  `artifact_ref`。
- 稳定前缀不因普通轮次、动态 Skill 激活、上下文压缩或恢复而重写。

## 3. 触发策略与边界

### 3.1 工作窗口

`context_window_tokens(task)` 读取冻结的 `model_bindings["planner"]`：

- 角色/profile 的有效 `max_context_tokens` 是运行预算；
- 若同时提供 provider `context_window_tokens`，取两者较小值作为安全上限；
- 旧任务或 portable fixture 才回退到 task metadata 的直接值。

provider 窗口是安全上限，不是 prompt 目标。`compaction_watermark_tokens` 保留历史实测验证过的
缓存安全工作水位：900K profile 为 316,800，1M profile 为 320,000；较小窗口按比例留出
system/tool/output 安全余量，不允许水位高于窗口。

### 3.2 触发条件

只有在以下任一条件成立且存在可压缩的完整历史段时才触发：

- **显式 entries checkpoint**：task metadata 的通用引擎策略
  `context_compaction={trigger_entries, retain_entries}` 达到阈值；用于故障注入、确定性回放或
  受控 checkpoint，不允许包含任务目标/工具序列；
- **prompt high watermark**：上次真实 provider 调用的 `prompt_tokens` 达到工作水位，并且自
  上次压缩后至少新增 8 个 transcript entry。批量调用中排队且未实际访问 provider 的动作不会
  覆盖最近一次真实 prompt 测量。

成功写入压缩后 `_last_prompt_tokens` 归零，必须等下一次真实 provider 调用的新测量才能再次
按水位触发，因此不会基于过期 token 数值连续压缩。

### 3.3 切点与目标比例

- 压缩切点必须落在完整 action/observation pair 的 action 边界；尾窗从 action 开始，不能把
  tool call 留在旧历史里而把对应 observation 留在尾窗。
- 尾窗至少保留最新完整 pair，且受 `retain_entries`（默认 8，最少 2）限制。
- 已知窗口时，规划器用有界确定性估算把 `checkpoint + retained tail` 约束在
  `watermark * 0.25` 以内（`COMPACTION_TARGET_RATIO <= 0.25`）。若单个不可拆分的最新 pair
  本身超界，仍完整保留该 pair，不通过破坏配对换取比例。
- 从未触发时不改写历史；两次压缩之间严格 append-only。

## 4. 有界、累积、可恢复的 Checkpoint 摘要

`RunContextCompaction` 记录 `run_id/generation/through_entry_count/through_turn/trigger_reason/
trigger_prompt_tokens/retained_entry_count/summary/compacted_at`。摘要只描述已压入 checkpoint 的
历史，不删 canonical events/evidence/artifact。

摘要保留：

- task objective/target/scope/resource scope、OutcomeContract、成功条件和官方交付要求；
- action 类型计数、observation kind/status 与最近/未解决观察；
- opaque `artifact_ref`、evidence-backed observation 计数；
- pending mutation/cleanup 的恢复要求、数量和脱敏目标；
- 最新 evaluator verdict、terminal candidates；
- retained/compacted entry 计数、canonical observation 总数与 checkpoint 说明。

第二次及后续压缩只增量处理上次 cutoff 之后新进入前缀的行，并与上一代摘要累积合并；不会把
旧前缀重复计数，也不会因一次新压缩丢失旧 artifact 指针、未决 observation 或 terminal
candidate。所有文本经过统一脱敏与长度上限，内部 ID、凭据和 session handle 不进入模型上下文。

## 5. 事件、Checkpoint 与恢复权威

- 新事件类型为 `RunEventType.CONTEXT_COMPACTED`；payload 携带完整 `RunContextCompaction`、
  generation、进入/保留计数、触发原因和可读 summary。
- `RunCheckpoint` 新增 `context_generation` 与 `context_compaction`。压缩事件与 checkpoint
  通过 `EventStorePort.append_event(..., checkpoint=...)` 在同一事务写入；事件序列号、lease
  fencing、幂等键和 checkpoint CAS 继续由唯一运行存储负责。
- 幂等键包含 run、generation 与 cutoff；重复写入同一压缩不得产生第二条事件。事件 payload
  摘要用于 UI timeline，但不作为执行、权限或终态权威。
- 恢复按 AgentInstance 归属过滤事件，要求 compaction generation 连续、cutoff 单调前移、尾窗
  存在，并要求 checkpoint generation/compaction 与最新 durable event 完全一致；缺事件、缺
  checkpoint、跨 run、gen 跳号、截断或不匹配均 fail-closed。
- 恢复只用 checkpoint 定位上下文边界，再从 canonical events 重建 transcript、证据与
  pointer 检查；Objective、scope、权限、mutation、evaluator 和终态不能从摘要重建。
- 无 EventStore 的 portable/in-memory checkpoint port 保存同样的 generation/compaction 字段；
  新进程完整恢复仍要求 durable EventStore。
- 父子 AgentInstance 各自维护 transcript/compaction；子压缩事件可带 owner provenance 转发，
  但子实例不会继承父 transcript，父恢复也不会采用子实例的 compaction。

## 6. 模型消息投影与缓存

`ProviderNativeModelCall` 对压缩后历史发送：

1. 不变的 system stable contract 与原生 `tools` 定义；
2. 一条 deterministic `role=user` 的 `Compacted history checkpoint: ...`；
3. checkpoint 后保留的完整 action/tool 对；
4. 当前动态状态尾部。

普通轮次只在尾部追加；最近一次请求中的动态尾部不会伪造进下一轮历史。因此相邻请求共享
`tools + system + checkpoint + untouched history` 的字节前缀；压缩只造成一次有意的冷启动，
之后重新进入 append-only 稳态。

验收使用真实 `ProviderNativeModelCall` 消息序列与确定性 prefix-cache provider 回放，按 provider
实际前缀顺序（原生工具定义在前、消息在后）计算公共前缀 token 比例，覆盖工具 schema 和追加
历史。稳态窗口必须 >=90%；这不是虚拟命中率，而是实际发出的消息/schema 前缀模拟。发布候选
仍需在 R5 用真实 provider usage 复验。

## 7. 模块归属与约束

- `packages/contracts/.../models.py`：`CONTEXT_COMPACTED`、`RunContextCompaction`、checkpoint 字段；
- `task_context_projection.py`：Task outcome/scope 的单一投影来源；
- `context_compaction.py`：预算/水位、切点、累积摘要、事件提交与恢复校验；
- `context.py`：稳定前缀、scope、checkpoint history 投影与 fail-closed 边界；
- `model_runtime.py`：checkpoint 的原生消息投影；
- `kernel.py`：最小调用接缝，不承载摘要/切点算法，保持 monolith 上限以下；
- `runtime_v3_execution.py`：冻结 model binding 保留 context budget/provider window。

禁止：按任务类型选择压缩策略、固定工具序列、每轮重建 prompt、用摘要恢复 scope/权限/终态、
删除旧 Evidence/Artifact、把平台内部 handle 放入模型上下文。

## 8. 验收矩阵

| 场景 | 必须证明 |
| --- | --- |
| 900K/1M 水位 | 316,800 / 320,000；profile budget 与 provider window 取安全较小值 |
| 未到阈值 | 零压缩、transcript 持续 append-only、stable prefix hash 不变 |
| 高水位/显式触发 | 只在阈值处产生一个 generation；成功压缩后重置旧 prompt 测量 |
| 切点与比例 | 尾窗从 action 开始；paired observation 不拆散；有界且 <=25% 目标 |
| 二次压缩 | 旧 artifact/unresolved/evaluator/terminal 状态累积，不重复计数旧前缀 |
| 脱敏与隐藏 handle | secret 不进入摘要；无 observation/evidence/artifact/memory 内部 ID |
| 事务与失败恢复 | 事件 + checkpoint 原子；跨 run/缺尾部/gen 跳动/不匹配 fail-closed |
| SQLite crash/resume | 恢复同一 summary，不重复产生 compaction，不丢 canonical observation/artifact |
| 多实例隔离 | 父/子 run 各自压缩，跨实例 transcript/checkpoint 不混入 |
| Provider 回放 | tools+system 前缀不变；checkpoint 稳定；稳态 cache >=90% |
