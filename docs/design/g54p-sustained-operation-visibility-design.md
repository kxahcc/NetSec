# G5.4P 补口设计卡：Sustained Operation 可见性、预算与控制

状态：**设计冻结并已接入实现**。补充 G5.4P 5.4/5.6/5.7 对持续作业读取面的缺口，不新增第二条
执行状态机。事实来源始终是 `SustainedOperationSnapshot/State` 与 canonical Run events。

## 1. 目标

operator 在 Professional Mode 或项目任务中能理解持续作业的：

- 目标、状态、当前 Run 与最近活动；
- 等待类型/原因/信号/下次唤醒与可执行控制；
- Run 批次、累计步骤、经过/剩余时长及恢复预算；
- 各 Run 的真实状态、终止原因、步骤/恢复次数与 cleanup/readback 证据；
- 任何 pending cleanup / cleanup_unverified 都可见，不用“面板有数据”代替验证。

## 2. 事实源与派生边界

- `agent/runtime/operation_contracts.py`：SustainedOperationSpec/Policy/State/Snapshot；
- `RuntimeV3OperationStore`/Coordinator：持久 Operation 与 lease/control 事实；
- `agent/runtime/operation_run_view.py`：从 canonical Run events 读取 run 状态、步骤数、
  pending mutation IDs；只读投影不得修改事件或补写成功；
- `runtime_v3_operation_views.py`：以 typed `SustainedOperationView` 合并 snapshot 与当前
  Run readback；预算为 policy 上限与当前计数之差，cleanup 读回未知时保持不清晰而非清零。
- `route_runtime_v3_operations.py`：project-scoped list/get/control API；每个 operation 先经
  project authorizer，不允许跨项目读/控制。

## 3. API 合同

| API | 作用 | 证据/错误 |
| --- | --- | --- |
| `GET /runtime-v3/projects/{project_id}/operations?include_terminal=` | 项目内 Operation 列表 | project authorize；返回 typed list 与 total |
| `GET /runtime-v3/operations/{operation_id}` | Operation 读取 | 404 unknown；403 wrong project |
| `POST .../operations/{operation_id}:pause` | operator pause | `OperationControlRequest`，返回新 view 或 typed 409/400 |
| `POST .../operations/{operation_id}:resume` | resume / 提升 max_total_steps | `OperationResumeRequest`，不得绕过 policy |
| `POST .../operations/{operation_id}:signal` | 发送 expected signal | `OperationSignalRequest`；仅 waiting/signal 有意义 |
| `POST .../operations/{operation_id}:cancel` | operator cancel | `OperationControlRequest`；保留原始终态与 reason |

所有 control 成功都 invalidate operation、runtime runs/run view、work sessions/tasks；不通过前端
乐观拼接终态。该 API 与既有 Run control/SSE 并存：Run control 管有界 Run，Operation control 管
持续作业策略；前端明确分开展示。

## 4. UI 位置与交互

### 4.1 Professional Task Tracking

当 active Run 带 `operation_id` 时渲染 `SustainedOperationPanel`：

1. Header：`持续作业`、operation_id、状态 Tag、Refresh；
2. Objective + task type/target context/continuity + last activity；
3. 当前 Run/状态/terminal reason + wait kind/signal/reason/next wakeup；
4. 预算卡：runs_started/max、steps/max、elapsed/remaining、max_resume_attempts/backoff；
5. Cleanup Alert：pending/unverified Run ID，否则“当前没有待清理或未验证的变更”；
6. operator controls：pause/resume/cancel/signal，分别使用当前 Operation status 和 wait kind；
7. Run history：序号、run_id、status/terminal reason、steps/resume attempts、updated_at 与 cleanup Tag。

### 4.2 Project Tasks

选中 Run 带 `operation_id` 时，在 task provenance 与 AgentTree 之间展示同一个
`SustainedOperationPanel`，保证 Project Tasks 不是只显示一个孤立 ID。

### 4.3 状态

- active：展示 pause/cancel，展示当前 run 与预算；
- waiting + signal：展示 expected signal 输入和 signal 操作；timer wait 展示 next wakeup；
- paused：展示 resume/cancel，保留 wait/cancelRequested 原值；
- terminal：不展示控制，保留终态、Run 历史与 cleanup 风险；不把 succeeded 自动推断成 cleanup verified；
- loading/error/404/403：统一 ProductMessage/Error 语义；`runs_truncated` 明确只展示最近 50 个。

## 5. 明确禁止

- 不在前端从 Run 列表拼出 Operation 状态、预算或服务端成功终态；
- 不以 `operation_id` 单独出现替代 Operation 事实；
- 不把 timer Trigger、Sustained Operation 和单 Run 状态混成同一对象；
- 不因 extra/unknown API 字段静默猜测；Pydantic/TS typed contract 必须同步；
- 不以“有控制按钮”代替授权/项目归属检查。

## 6. 验证与收口标准

- Unit：view builder 覆盖 wait/signal、预算计算、pending mutation、cleanup_unverified、runs 截断；
- API：项目过滤/authorizer、404/403、pause/resume/signal/cancel 记录与返回模型；
- Frontend contract/build：typed product-api、Operation panel 在 Professional/Project Tasks 均接入，
  四条控制路径可见，所有文案双语文案，未构造审计 workflow；
- Browser：真实 API fixture 覆盖 active/waiting/paused/terminal/403/404/空列表，1440/390、
  zh/en、console/network/overflow 通过；面板文字与原始 API 回读一致。
