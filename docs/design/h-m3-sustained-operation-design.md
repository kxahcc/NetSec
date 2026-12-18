# H2.3 Sustained Operation 与 Durable Run 详细设计

状态：H2.3 已实现并通过离线回归
Authority: [`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`03-events-checkpoint-recovery.md`](../runtime-v3-contracts/03-events-checkpoint-recovery.md)、
[`r0-implementation-roadmap.md`](r0-implementation-roadmap.md)

## 1. 目标与边界

H2.3 为 `continuity_mode=sustained` 提供持久协调层，使同一个 Project/WorkSession
可以围绕长期目标连续调度多个**有界、可恢复、可终态**的 Run。该层不成为第二套执行、
证据或终态真相：

- `RunEvent` 与 Run checkpoint 仍是执行、证据、动作、清理和终态的权威；
- Sustained Operation 只持久化长期目标、预算、时间窗、Run 链、等待/续跑策略和协调租约；
- 每次 Run 仍受自己的 `max_steps`、lease、mutation cleanup 和 terminal contract 约束；
- 平台恢复和续跑不依赖模型摘要来重建 scope、权限、证据或终态；
- benchmark、CTF、竞赛和真实授权场景只通过同一协调接口组合，不引入任务型专用分支。

## 2. 持久实体

### 2.1 SustainedOperationSpec（创建后不可变）

| 字段 | 语义 |
| --- | --- |
| `operation_id` | 长期作业身份 |
| `project_id` / `work_session_id` | 项目与工作会话归属；H2.3 不替代 R2 的产品聚合 |
| `objective` | 长期目标摘要 |
| `run_template` | 由调用层提供的不可变 Run 请求模板；运行时只透明保存，不解析业务字段 |
| `policy` | Run 数、总步数、时间窗、等待退避、自动续跑和恢复次数上限 |
| `metadata` | 调用层扩展信息；不能定义固定工具链或 workflow |

### 2.2 Operation state

Operation 状态为 `active / waiting / paused / succeeded / partial / failed / cancelled`。
`waiting` 必须记录等待类型、原因、是否需要显式 signal 或 timer，以及下一次可唤醒时间。
Run 的 `paused / failed / partial / succeeded` 不会自动等同于 Operation 的终态。

### 2.3 Run link

每次调度使用独立、确定性的 `run_id`，并持久化以下关联信息：

- `sequence` 与 `run_id`（唯一）；
- 最近观察到的 Run 状态、终止原因、事件 cursor 和累计 step 数；
- 该 Run 的 resume attempt 数；
- 预留/已启动/终态时间。

预留 link 与 Run 创建分离。若节点在预留后崩溃，接管者会复用同一个 `run_id` 继续启动，
而不是创造重复 Run。

实现上仅使用 `runtime_v3_operations` 与 `runtime_v3_operation_leases` 两张协调表；Run link
随 Operation state JSON 版本化保存，不复制 Run 事件、checkpoint、证据或终态表。

## 3. 租约、接管与 fencing

- Operation coordinator 必须持有 `runtime_v3_operation_leases` 中的租约；
- `revision` 是 fencing epoch，不是心跳计数；同 owner 续租只延长过期时间，不改变 token，
  其他 owner 接管才递增 revision；
- 租约被其他 owner 接管后，旧 owner 或旧 revision 的所有 Operation CAS 写入均被拒绝
  （`LeaseConflict`）；
- Operation 状态写入同时校验 `owner_id + revision + version`，防止双协调器重复创建 Run；
- Run 自身仍使用 `runtime_v3_run_leases`；Operation lease 只保护调度决策，不替代 Run lease；
- Run event append 同样校验 lease 的 `owner_id + revision`；`Kernel` 内的 lease 快照在
  owner 接管前保持有效，接管后立即失效，不引入第二套锁或 per-tool fencing 逻辑；
- 默认部署是每个 Run 一个有效执行 worker、每个 Operation 一个有效 coordinator；同一目标
  mutation 继续由 ToolRuntime 的进程内锁和持久 mutation 记录保护，不扩张成多节点分布式锁协议；
- 接管者从 SQLite 读取 Operation spec/state、Run link、Run events 和 checkpoint 后继续，
  不在进程内存中缓存唯一真相。

## 4. 调度与等待语义

### 4.1 启动与续跑

1. 无 Run 时，预留首个有界 Run，再交由 Run worker 启动；
2. Run 为 `planned/running` 且清理/预算允许时，本周期不重复创建 Run；若 Run lease
   已失效，则由接管者按原 `run_id` 恢复；
3. `awaiting_approval`、`awaiting_user` 等待显式 durable signal；
4. `evaluator_pending`、`verification_pending` 以及可恢复的 provider/platform failure
   等待退避 timer，只有策略允许且未超过恢复次数时才 resume 原 Run；
5. Run 终态后，仅当 policy 明确匹配该状态/原因、Operation 预算与时间窗仍有剩余且
   没有未验证 mutation 时，才创建下一个 Run；
6. 无法继续时必须保留真实 `waiting / paused / partial / failed`，不能重写成成功。

### 4.2 Budget 与时间窗

- `total_steps` 由 Run 的 `step.completed` 事件增量累计，不依赖模型文本；
- 达到 `max_total_steps` 后停止自动 resume/续 Run，状态保持可审计的 `paused`；
- 超过 `max_duration_seconds` 后不再创建新 Run；若仍有活动 Run，则请求取消并如实标记
  `partial`（已有进度）或 `failed`（无有效进度）；
- 取消 Operation 必须向当前 Run 传播，且之后任何 supervisor tick 都不得再启动新 Run。

### 4.3 Cleanup 保护

Run stream 中存在尚未 `mutation.cleaned` 的 mutation 时，Operation 不得据此启动后续 Run
或宣称成功完成；状态进入 `waiting`，等待 readback/cleanup 或人工处理。

## 5. 模块归属

- `operation_contracts.py`：policy/state/snapshot DTO 与不变量校验；
- `operation_store.py`：最小两表持久化与版本/租约 CAS；
- `operation_run_view.py`：只读投影 Run event/cursor/step/mutation signal，不写 Run 真相；
- `operation_decisions.py`：只根据 policy + snapshot + Run view 生成 resume/wait/continue/terminal 决策；
- `operation_controls.py`：显式 signal/pause/resume/cancel 命令；
- `operation_coordinator.py`：单租约 tick 调度和有界 Run 链推进；
- `sustained_operation.py`：稳定公共导出，不承担业务逻辑；
- `RuntimeV3SQLiteStore`：继续只拥有 Run event/checkpoint/run lease；
- `RuntimeV3RunManager`：实现框架层 Run executor port，负责把 Operation 调度决定转换为
  `start / resume / pause / cancel`，并保持现有单 Run 生命周期；
- Kernel 只增加“审批 pending 是等待而非继续执行”的明确语义，不读取 Operation 表。

## 6. 验收矩阵

| 场景 | 必须证明 |
| --- | --- |
| 多 Run 持续作业 | 每次 Run 有界、终态独立，后续 Run 使用新 `run_id`，总预算累计 |
| Evaluator/provider waiting | 未收到 feedback/恢复前不误判终态，退避后可 resume 原 Run |
| Approval waiting | pending approval 立即 pause；未 decision 不自动 resume；durable decision 后才 resume |
| 重启与 cursor/checkpoint | 新旧 manager 复用 SQLite 恢复，pending action 不盲目重放 |
| 预留后崩溃 | 未创建 Run 的预留 link 在重启后复用原 `run_id`，不生成重复 Run |
| 节点接管 | 租约过期后新 owner 接管，旧 owner 写入被 fencing，无重复 Run |
| 预算/时间窗 | 达到上限不续跑，状态诚实且不会在外层重写成成功 |
| 取消传播 | Operation cancel 到当前 Run，取消后 supervisor 不再启动后续 Run |
| Cleanup guard | 未清理 mutation 阻断后续 Run 与成功终态 |

所有验收均使用确定性时钟、离线 Run/event fixture 与故障注入完成；live run 只做最终确认，
不作为集成调试器。
