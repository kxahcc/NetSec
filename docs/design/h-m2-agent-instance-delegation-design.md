# H-M2 AgentInstance、委派合同与运行边界详细设计

状态：H2.1、H2.2 与 H2.3 已按本设计实现并通过 AgentInstance 解析、共享 Run 事件流、并发锁/租约、
取消传播、结构化回执、持久化恢复与 Sustained Operation 离线 golden trace（2026-12-18）。
H2.3 协调器细节见 [`h-m3-sustained-operation-design.md`](h-m3-sustained-operation-design.md)。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`r0-design-decisions.md`](r0-design-decisions.md)、
[`h-m1-configuration-registry-design.md`](h-m1-configuration-registry-design.md)

## 1. 不变量

1. **Run 是唯一执行、证据、审批和终态真相源**；AgentInstance 是 Run 内的执行参与者，
   不是第二套 Run 或第二套结算。
2. 每个 AgentInstance 在创建时冻结 `EffectiveAgentProfile`：
   `Preset × Role × TargetContext × ContinuityMode × ProjectPolicy × RunContract × Environment`。
3. 子实例只能继承或收窄父实例 scope、资源、预算和权限；不能提升权限、改写项目策略或
   覆盖官方 Evaluator 权威。
4. 父实例默认只接收结构化 `DelegationResult` 与证据/artifact 指针，不接收子实例全部原始
   工具输出；需要下钻时显式读取。
5. 委派、取消、失败、超时和清理都必须作为同一 Run 的真实状态事件可追溯；任何未知副作用
   先 readback/补偿/清理，禁止盲目重放。

## 2. AgentInstance 身份与冻结字段

`AgentInstanceSpec` 至少冻结：

- `agent_instance_id`、`run_id`、`parent_agent_instance_id`、`depth`；
- `preset_id`、`role`、`target_context`、`continuity_mode`；
- `effective_profile_hash`、`registry_version`；
- 子目标 `objective`、`task_type`、允许的 scope/resource 子集；
- `max_steps`、token/cost/time 预算和 remaining parent budget 快照；
- 模型 provider/model/route 与 `reasoning_effort` 的冻结绑定；
- 结构化返回 contract 与 provenance 元数据。

根实例 ID 由 Run 创建时生成并冻结；子实例 ID 由平台生成，不能由模型伪造内部 ID 或修改
父级绑定。模型只提交语义动作：目标、可选白名单内的 Preset、可选思考强度和有限步数请求，
由平台解析和冻结。

## 3. 委派合同

### 3.1 `DelegationRequest`

必需：

- `role`、`objective`；

可选：

- `context`（父提供的任务相关事实/证据指针摘要，不透传无关历史）；
- `preset_id`（必须在父级 Preset/Role/Project/Run 白名单内；未指定则继承父 Preset）；
- `reasoning_effort`（在全局/项目/平台允许集合内）；
- `max_steps`（只能请求不超过父策略和剩余预算的值，最终取最小值）。

`target_context` 与 `continuity_mode` 在同一个 Run 内由父实例继承，子请求不能把它们切换成
另一语义；独立根任务可在创建 Run 时显式选择。

### 3.2 `DelegationResult`

成功、部分、阻塞和失败都必须真实返回：

- `status`：`completed | partial | failed | blocked | cancelled | unavailable`。`completed` 表示子任务
  正常收束并交付了回执（无 verifier 的子 Kernel 以 `partial/model_finished` 结束时，委派边界映射为
  `completed`）；它不代表证据已被确认，父/根 Run 的 Judge、verifier、evaluator 仍是最终权威。
  预算耗尽、暂停、清理未完成等才返回 `partial`；失败、取消、策略阻塞分别如实映射；
- `summary`、`key_findings` 或 `deliverables`；
- `evidence_refs`、`artifact_refs`、claim/verdict/evaluator 引用；
- `agent_instance_id`、`parent_agent_instance_id`、`preset_id`、`role`、
  `target_context`、`continuity_mode`、`effective_profile_hash`；
- `unresolved_gaps`、`blocking_reason`、`next_recommended_action`；
- 实际 steps/token/cost 消耗与剩余父预算；
- 模型、provider 身份和登记的时间/环境 provenance。

未验证候选必须标记为 candidate；不能把子实例 summary 自动提升为 confirmed finding。

## 4. 解析流程（H2.1）

`RuntimeV3AgentInstanceResolver.resolve_child(...)`：

1. 读取父 `TaskSpec.agent_profile`，校验 delegation 已启用、目标 role 在白名单、深度/次数/步数
   未超限；
2. 用 `RuntimeV3HarnessRegistry` 解析子 Preset/Role/Profile；校验白名单、兼容性与
   `target_context/continuity_mode` 继承；
3. 计算受限预算：子请求上限、父委派策略上限、父剩余预算三者取最小值；
4. 解析并冻结模型与 `reasoning_effort`；模型路由仍来自全局 ModelConfig；
5. 生成冻结的子 `TaskSpec`（含 `agent_instance_id`/`parent_agent_instance_id`）和
   `AgentInstanceSpec`，再交给 DelegationPort 执行；
6. 结果回到父实例前通过统一 `DelegationResult` schema 校验和脱敏，写入同一 Run 的事件/
   证据链路。

任何一步失败都返回明确的结构化拒绝（或 block observation），不触发隐式 fallback 或越权执行。

## 5. 并发、共享 Run 事件流与取消（H2.2，已实现）

### 5.1 共享 Run 事件流

`AgentInstanceEventStore` 为子 Agent 提供隔离的虚拟 Run 视图，但把所有可审计事件写入父 Run：

- 子实例的 model/action/observation/evidence/tool/mutation 事件以 child `correlation_id` 写入父 Run；
- 子实例生命周期使用 `agent_instance.started / completed / paused / cancelled` 事件，不会改变父 Run 的终态；
- 子实例的 checkpoint 留在实例视图，父 Run 的 checkpoint 不被覆盖；
- 所有子事件 idempotency key 带 `agent-instance:{instance_id}:` 前缀，避免与父/兄弟实例冲突；
- 单个 AgentInstance 的 `RUN_CREATED`、报告生命周期不转发，父 Run 仍是唯一报告与终态真相。

### 5.2 租约、幂等与共享证据

- 子实例继承父 Run 的 lease；代理写入仍然携带父 lease，租约被接管后旧 owner 的写入被 `LeaseConflict` 拒绝；
- 子实例共享父 `EvidenceLedger`，证据按 observation/artifact/target 身份绑定；父回执携带可用证据引用，父后续可继续引用；
- 子实例的审批与 mutation 状态使用同一个 ToolRuntime，不创建第二套审批/清理记录；
- 子实例继承父 Run 的 `session_scope_id`；同一 Run 内的父子 Agent 共享 HTTP cookie jar、Browser
  session 与 Shell/process session 身份，登录取证的认证态可被后续专业角色复用；不同 Run 使用不同
  `session_scope_id`，会话不跨 Run 串扰；
- 父 Run 恢复时，子事件不得直接进入父模型 transcript/observation；父只恢复自己的观察和 `DelegationResult`，证据账本可恢复全部 canonical evidence。

### 5.3 并行只读与目标写锁

- `InProcessDelegationPort.delegate_many` 使用有界线程池并发执行独立子实例，结果按请求顺序合并；
- 纯本地只读的 `PYTHON_RUNTIME` 能力（无 `implicit_session`、无 `raw_execution`）由平台按执行语义
  判定为并发安全，无需模型记忆额外标签；显式 `concurrency_safe` 可覆盖；
- 共享会话、原始进程、远程 MCP 或未知执行状态默认走 ToolRuntime 串行锁，避免共享进程/会话竞态；
- 同目标 mutation 使用 `ToolRuntime` per-target lock；同一 ToolRuntime 内的 mutation scope 共享，父子/兄弟实例不能并发写同一目标；
- mutation 状态不再按实例 run_id 隔离，而是按共享 Run 的 ToolRuntime 作用域和目标规范化身份绑定；
- baseline/mutation/rollback/readback 使用共享 observation 顺序 rank 校验，不能用不同实例各自的 step 数字伪造先后关系；
- 并行分析不会绕过 scope、policy、approval、cleanup/readback；读并发只扩大独立分析吞吐，不改变
  写操作的 per-target 串行和 mutation 证据顺序。

### 5.4 取消与审批传播

- Kernel 的 `control_check` 透传给子 AgentKernel；父 Run 请求 `cancel` 后，子实例在下一个 loop 边界如实返回 `cancelled`；
- 子实例的 `cancelled` 只产生 `agent_instance.cancelled`，父 Run 继续由自身 Kernel 处理终态；
- 审批 gate 由同一 ToolRuntime 共享，审批 id 仍绑定 action hash、target 和 scope hash；
- 未清理 mutation 通过共享 ToolRuntime 的 `pending_mutations()` 进入父 Kernel/Context 的有效 mutation 状态，父不能带着子实例的 pending mutation 成功结束。

### 5.5 测试门

- 子事件写入父 Run、父状态仍为 RUNNING；
- stale lease 拒绝子写入；
- 父取消在子 loop 边界传播；
- 子证据进入共享 EvidenceLedger 和父回执；
- 父子 Agent 在同一 Run 内共享 HTTP/Browser/Shell 会话，同时不同 Run 会话隔离；
- 纯本地只读能力在真实 ToolRuntime 上并发，共享会话/原始执行能力保持串行；
- 同目标跨实例 mutation 串行、补偿与 readback 后重新放行；
- `delegate_many` 并发执行且事件仍写入同一 Run。

H2.3 以 Run lease fencing 和最小 Operation 协调器完成节点接管与自动续跑；子实例不做第二套
独立 supervisor，父 Run 重启时按未知委派结果恢复并要求 readback，而不是盲目重放。

## 6. 持久化与恢复（H2.3，已实现）

- `RunEvent` 是唯一 append-only 真相；AgentInstance 的创建、委派、回执、取消和状态变化
  写入同一 Run 事件流（以 correlation/instance id 关联）；
- checkpoint/cursor 能恢复 AgentInstance 绑定、预算剩余、pending delegation 和父子关系；
  pending delegation 按未知结果恢复，不创建第二套子实例调度真相；
- provider/network/evaluator/approval waiting 是可恢复状态；恢复前必须 readback/确认未知
  副作用；
- Sustained Operation 只在相同 Project/WorkSession 下创建后续有界 Run，不把一个 Run 做成
  无限上下文；竞赛/评测继续遵守 Competition/ChallengeSession 隔离、wall-time、取消与清理规则；
- 恢复不得因模型摘要重建权限、证据或终态；必须恢复冻结配置和 durable event 指针。

## 7. 与现有实现的边界

- H2.1/H2.2 已接入冻结解析、共享 Run 事件代理、父 lease fencing、共享证据、目标 mutation 锁、
  取消传播和并发委派；
- H2.3 已接入 `owner + revision` fencing、Operation lease/version CAS、有界 Run 链、
  provider/evaluator/approval waiting、预算/时间窗、取消和清理保护；
- Operation 只调度有界 Run，不复制 Run 执行、证据或终态；子实例仍只存在于父 Run 事件与
  checkpoint 中；
- H2.3 已由离线 golden/fault-injection 回归验收，未以 live run 作为调试器。

## 8. 验收门

### H2.1

- 根/子 AgentInstance 冻结字段与确定性解析测试；
- Preset/Role/TargetContext/ContinuityMode 维度继承、白名单、深度/次数/预算超限拒绝测试；
- `DelegationResult` 结构化回执、证据/artifact 引用、未验证候选标记、诚实状态映射测试；
- 旧仅含 `role/objective/context` 的调用保持兼容。

### H2.2 / H2.3

按 roadmap 的并发、锁/租约、幂等、清理/readback、取消传播、重启/节点接管、waiting/resume、
不轻信摘要和禁止副作用重放的 fault-injection 与 golden trace 测试验收。
