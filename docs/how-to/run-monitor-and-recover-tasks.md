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

Headless CLI 可直接在同一 Run 上追加预算，不需要改原 YAML 或重新开跑：

```bash
netsec run --task challenge.yaml --resume \
  --max-cost-usd 0.50 --max-uncached-tokens 500000

netsec competition --task competition.yaml \
  --sessions-dir runtime/competitions \
  --session-id my-session --resume \
  --max-cost-usd 4.72 --max-uncached-tokens 2096000 --max-tool-calls 3866
```

追加预算只允许提高同一个 Run 的冻结上限，不清零已用量；恢复后 Runtime 会向模型明确注入
“预算已扩展、继续当前状态”的上下文提示，避免模型把之前的 `budget_exhausted` 中断误当成任务结束。
`max_total_tokens` 会把缓存命中的上下文 Token 也累计进去，长会话应优先使用
`max_cost_usd` 与 `max_uncached_tokens` 作为主要预算。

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

如希望 headless 运行同步出现在 Web 的“项目管理”“项目任务”和会话列表中，可在 challenge YAML 中启用
`publication.enabled: true`，或在命令中传 `--publish-home <runtime-home>`。`--project-id`、
`--project-title`、`--work-session-title` 可指定登记信息，`--no-publish` 可关闭；恢复同一 Run 会复用
原项目与工作会话，不会重复创建。项目与会话删除在 Web 中保留运行、证据和报告审计历史，存在活动运行时
需要先取消或结束运行。

隔离竞赛会话：

```bash
netsec competition --task competition.yaml --sessions-dir runtime/competitions
netsec competition --task competition.yaml --sessions-dir runtime/competitions --resume
netsec competition --campaign campaign.yaml --sessions-dir runtime/competitions --resume
```

便携包上的完整最小示例见
[运行第一个 Headless Benchmark](../tutorials/run-first-headless-benchmark.md)；托管评测的打包、SP 接入和
平台对账流程见 [运行 TSecBench 托管评测](run-tsecbench-evaluation.md)。

挑战/竞赛 YAML 的字段与示例在 `tests/fixtures/runtime-v3/` 和
[挑战会话合同](../runtime-v3-contracts/24-challenge-session.md) 中维护。Headless 运行仍受相同预算、
Scope、审批、证据和清理规则约束。

## 检查最终结果

在 Run 详情与报告页检查：

- `status` / `terminal_reason`；
- canonical Finding 与 Verdict；
- 分析摘要与判定理由以 Markdown/公式渲染显示；Evidence 与 Artifact 哈希/来源保留在技术导出中；
- Artifact 先打开产品内预览（Markdown/JSON/文本/图片/PDF），确认内容后再下载原始文件；
- Mutation 的 baseline、rollback 和同路径 readback；
- 无活跃 lease、未决审批或未清理任务；
- 最终报告块、来源 Run、证据 ID 与导出。

预算、Provider 或合同失败必须如实记录；不得将失败改写成完成。

## 用一段提示启动评测或竞赛任务

评测平台的启动说明不需要变成新的内置 workflow。把完整的自然语言说明作为普通任务目标交给 Agent 即可：

- Web：在已授权项目的 Agent 对话中粘贴说明，或在项目材料中加入说明文件后引用它；
- Headless：把说明写入 challenge YAML 的 `task.objective`（单任务目标上限 32,000 字符），在
  `execution` 中选择通用 preset/role，按需给出 `secret_env` 和运行预算；
- 凭据：平台 token、VPN 凭证和其他秘密通过 Secret Store/受控环境变量提供，不写进提示、项目材料、
  URL 或 Git；
- 授权范围：如果平台会动态分配题目地址，在项目/任务的 Scope 中只授权平台明确允许的 API 主机和
  靶场网段/CIDR；不要用全互联网通配 Scope 代替授权。

Agent 通过普通 HTTP、shell、浏览器、委派和证据能力自行读取题目清单、决定启动哪些题目、运行工具、
提交答案、关闭容器和调整优先顺序。平台不解析某个 benchmark 的接口名称，也不预置固定工具序列；
模型仍是探索与调度的决策者，平台负责 Scope、预算、审批、证据、清理与终态。

多题无人值守运行时，优先使用 `netsec competition --campaign` 的共享预算策略，让有真实进展的题在
总预算内获得有限续算；单题槽位有并发或时限要求时，也应在提示中说明目标约束，由 Agent 根据平台
返回的剩余额度、状态和错误自行安排。预算与调度字段见
[配置模型与预算](configure-models-and-budgets.md)。

对动态靶场或外部资源，Agent 必须遵守通用韧性规则：start/stop/reset 等会分配资源的操作只在接口声明
幂等时进行有界重试；超时或响应缺失后先通过题目清单/状态接口对账，再决定是否重试；`stop` 后旧 IP/端口
立即失效，不得沿用到重新 `start` 的题目；若自己的操作破坏了隔离环境，应使用受支持的 reset/reprovision
路径并验证健康状态后再继续。

