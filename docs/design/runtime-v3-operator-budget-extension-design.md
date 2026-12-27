# Runtime V3 操作员预算扩展与同 Run 接续设计

状态：**当前有效设计**。实现状态、提交号、测试计数和实测证据只记录在路线图、收口账本与审计文件。

## 1. 产品规则

一次 Run 因执行预算耗尽进入 `partial / budget_exhausted` 时，操作员可以在不新建 Run、不重跑
已完成步骤的前提下补充上限，并继续同一个 `run_id`。

预算扩展覆盖五个独立上限：

- `max_cost_usd`
- `max_uncached_tokens`
- `max_tool_calls`
- `max_total_tokens`
- `max_steps`

扩展只能单调提高有限上限；不能降低、清零、恢复 unlimited，或把无限上限改成有限值。至少一项
必须实际提高。一次补充没有得到依据的字段保持原值，模型或子 Agent 不能自行扩展预算。

项目、会话和全局预算仍是新 Run 的正常边界。操作员在已耗尽 Run 上补充预算属于显式的单 Run
授权：它只修改该 Run 的冻结执行 manifest 与根角色有效上限，不回写项目默认、会话默认或系统
全局配置。每次补充以 `budget_extension` 审计记录保留前后值和生效值。

## 2. 持久化与恢复

`RuntimeV3SQLiteStore.extend_run_budget` 在一个事务中完成读取、校验、manifest 更新和审计写入：

1. 仅允许处于可恢复终态且目标字段为有限正值的 Run；
2. 按 run limit 与根角色 limit 的紧致交集计算当前有效上限；
3. 提高 `execution_budget.run_limits`，并在根角色限制更紧时同步提高该根角色限制；
4. 更新 `run_budget_policy` 与 `budget_extensions` 历史；
5. 保留 `TaskSpec.task_id`、授权范围、模型、环境、能力包与全部既有事件。

`RuntimeV3RunManager.resume` 在修改终态或预算前先完成 adapter、环境和任务闭包预检，然后调用
原子扩展并追加 `RUN_RESUMED`。事件必须携带与持久化记录完全一致的 `budget_extension`，且至少
一项真正提高；伪造、缺失或不一致的扩展在事件存储层拒绝。恢复后从原事件流重建预算账本，
既有模型、token、成本和工具使用量不得重置。

## 3. 前端体验

Run 详情页与 Agent Chat 侧栏共用 `RuntimeV3RunControls`。当且仅当 Run 为
`partial + budget_exhausted` 时显示“补充预算并继续”，打开共享预算弹窗：

- 每项展示已用量、当前有限上限或“不限制”；
- 追加额只表示在上限之上增加的数值，提交时换算为新的总上限；
- 接近或已经超过上限的有限项预填保守建议追加量，其余项留空；
- 无有限上限时明确告知没有可追加字段；
- 提交后刷新同一 Run 的实时视图，成功与失败都使用本地化反馈；
- 桌面和窄屏均为可滚动的单列字段布局，不出现横向溢出。

所有标签、单位、错误与成功反馈提供中英文 key；`USD` 与模型/工具 ID 等技术原文保持原样。

## 4. 验收要求

- 预算耗尽的 Run 未提供更高上限时拒绝恢复；
- 低于或等于当前值、零、负值、非有限值和 unlimited 扩展全部拒绝且不修改任务；
- 合法扩展原子更新 manifest、根角色限制、policy 与审计历史；
- `RUN_RESUMED` 必须与持久化扩展逐字段一致，不能伪造；
- 恢复后原 `run_id` 的事件序列连续，累计模型/token/成本/工具调用和步骤均保留；
- 浏览器可从 Run 详情打开弹窗、提交默认追加值并观察到同一 Run 回到 `running`，时间线保留
  原预算耗尽与新的恢复事件；
- 常规 `ModelProvider`、项目/会话默认、授权范围与能力边界不因单 Run 补充而被改写。
