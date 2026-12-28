# 运行、监控与恢复任务

Runtime V3 的所有执行都落到同一个 `run_id` 事件流。本页说明从启动到终态的操作路径。

## 从 Web 启动

1. 在 Agent 对话或专业模式选择当前项目与会话；
2. 检查本次运行配置：模型、思考强度、执行环境、能力包、记忆模式、预算与步数；
3. 提交目标并确认授权/审批；
4. 在运行详情观察状态、时间线、Agent Tree、工具调用、证据、报告与预算。

模型负责探索、机制选择和工具选择；平台阻止越权、未审批副作用、未清理变更和未证明结论。

## 运行控制

- **暂停**：在安全边界允许时停止继续调度，保留事件与工作区；
- **恢复**：从持久化事件、checkpoint 和剩余预算继续；服务崩溃后的遗留 `running` Run 由 lease/fencing 接管；
- **取消**：请求终止并进入可审计清理流程；
- **补充预算**：仅 `partial / budget_exhausted` 时可用，在同一 Run 上追加一个或多个上限后继续；
- **审批**：请求变更、外部副作用或高成本动作时进入审批队列，批准/拒绝都会成为事件。

## 运行状态

| 状态 | 含义 |
| --- | --- |
| `planned` | 已创建，尚未进入执行 |
| `running` | 正在执行 |
| `paused` | 暂停或等待用户/审批/外部反馈 |
| `succeeded` | 满足任务交付与验收要求 |
| `partial` | 已产生部分结果但未满足完整目标，例如预算耗尽 |
| `failed` | 平台/模型/工具失败，原因保留在事件中 |
| `cancelled` | 操作员取消并完成状态记录 |

状态来自持久化事件推导，不从模型自然语言或 HTTP 200 推断。

## 恢复预算耗尽的任务

1. 查看“预算耗尽”与各上限的已用量；
2. 追加有限预算值。追加只增加上限，不会清零已用量；
3. 提交后继续同一 `run_id`，已执行的步骤、证据与改动保留；
4. 恢复前后值进入 `budget_extensions` 与 `RUN_RESUMED` 事件。

如果 Run 因模型、工具或平台失败终止，只有可恢复原因才允许恢复；审批、Scope 或目标本身变化需要
创建新的执行，不能伪装成原 Run 正常继续。

## Headless CLI

不启动控制面时，可用声明式 challenge 文件运行同一 Runtime：

```bash
netsec run --task challenge.yaml
netsec status --task challenge.yaml
netsec pause --task challenge.yaml
netsec cancel --task challenge.yaml
netsec resume --task challenge.yaml
```

隔离竞赛会话：

```bash
netsec competition --task competition.yaml --sessions-dir runtime/competitions
netsec competition --task competition.yaml --sessions-dir runtime/competitions --resume
netsec competition --campaign campaign.yaml --sessions-dir runtime/competitions --resume
```

挑战/竞赛 YAML 的字段与示例在 `tests/fixtures/runtime-v3/` 和
[挑战会话合同](../runtime-v3-contracts/24-challenge-session.md) 中维护。Headless 运行仍受相同预算、
Scope、审批、证据和清理规则约束。

## 检查最终结果

在 Run 详情与报告页检查：

- `status` / `terminal_reason`；
- canonical Finding 与 Verdict；
- Evidence 与 Artifact 哈希/来源；
- Mutation 的 baseline、rollback 和同路径 readback；
- 无活跃 lease、未决审批或未清理任务；
- 最终报告块、来源 Run、证据 ID 与导出。

预算、Provider 或合同失败必须如实记录；不得将失败改写成完成。

