# 配置模型与预算

本页说明如何接入模型 Provider，以及全局、项目、会话、Run 和委派之间的模型与预算关系。

## 所有权与优先级

- **系统设置**：Provider、模型目录、能力/价格元数据、凭据、全局默认路由和全局预算；
- **项目**：默认模型/思考强度、允许使用的模型集合、成本/Token/工具预算上限与执行环境边界；
- **会话**：在项目允许集合内设置默认模型、思考强度、环境、能力包与预算；
- **Run**：启动时从上级交集选择，并冻结本次最终配置与来源；
- **子 Agent**：只能使用父 Agent 被允许的模型集合与从父级剩余预算划出的子预算。

覆盖顺序为“子 Agent 本次指派 > Run 覆盖 > 会话默认 > 项目默认 > 角色默认路由 > 全局默认”。
父级限制是边界，下级配置只能收紧，不能通过覆盖扩大权限、预算或模型范围。

## 在 Web 中配置模型

1. 进入 **系统设置 → 默认模型**；
2. 选择 Provider 与后端，填写模型 ID、Base URL、API Path 和认证环境变量名；
3. 输入 API Key，或通过受控 Secret 注入；密钥只写不回显；
4. 使用“检查配置”和“测试模型连接”确认真实连接状态；
5. 配置全局未缓存 Token、成本与工具调用上限后保存；
6. 在 **系统设置 → 角色模型** 中，如需要，可把角色绑定为能力画像或默认路由；项目与会话的明确选择仍优先。

模型目录来自 LiteLLM 元数据、供应商探测、内置定价与本地覆盖。自定义兼容端点不会被伪造成可列出目录，
但可以直接输入模型 ID 并用真实连接检查验证。

## 思考强度

平台统一使用：

```text
none · minimal · low · medium · high · xhigh · max
```

只有能力目录声明支持推理控制的模型才接受显式思考强度；未选择时使用模型/角色默认值。无效值在请求层
拒绝，不会静默改为另一个值。

## 执行预算

Run 可以约束五项上限：

| 字段 | 含义 |
| --- | --- |
| `max_cost_usd` | 估算与已报告成本累计上限；未定价模型不凭空估算成本 |
| `max_uncached_tokens` | 未命中缓存提示词 + 生成 Token 上限 |
| `max_tool_calls` | 实际执行的工具调用上限 |
| `max_total_tokens` | Run/根角色累计输入（含缓存命中）与输出 Token 上限，按最紧约束生效 |
| `max_steps` | 模型决策步数上限 |

预算在 Run 创建时冻结。项目、会话与 Run 只可收紧上游上限；`0` 表示对应全局字段不限制。

硬预算不是“按历史平均花费继续跑”：运行时按调用前投影保留 5% 收尾余量，并使用保守的成本投影。
因此如果一道题历史上平均花费 `$0.05`，应给它配置高于峰值的单题上限，而不是只给 `$0.05`。达到硬上限会
成为 `partial / budget_exhausted`，不会伪装成完成。

`max_total_tokens` 是累计吞吐上限，不是计费上限：缓存命中的重复提示词也会计入。长时限、高缓存命中
的 Agent 会话应以 `max_cost_usd` 和 `max_uncached_tokens` 控制经济预算；只有确实需要限制累计上下文
吞吐时才设置 `max_total_tokens`。

## Headless 与竞赛预算

`netsec run` 的 challenge YAML 和 `netsec competition` 的 task YAML 都可以在 `limits` 中声明：

```yaml
limits:
  max_steps: 96
  wall_time_seconds: 3600
  max_cost_usd: 0.12
  max_uncached_tokens: 1000000
  max_tool_calls: 256
```

这些上限会进入同一个 `ExecutionBudgetLedger`，覆盖主模型、Judge/Verifier、子 Agent 和工具调用。便携
OpenAI-compatible provider 使用内置 reviewed pricing；模型未知但没有成本上限时可以运行，一旦配置
`max_cost_usd`，就必须在 `provider.pricing` 中给出 `input_usd_per_million`、
`output_usd_per_million`（及可选 `cached_input_usd_per_million`），避免把未知模型误当成免费模型。

多题竞赛默认使用静态预留，也可以显式启用共享预算池：

1. 每题独立 `ChallengeSession`，各自拥有 workspace、SQLite、artifacts、单题预算和墙钟硬截止；
2. 不声明 `budget_policy` 时，外层预算必须至少覆盖各题上限之和，保留旧版可预测语义；
3. 声明 `budget_policy.mode: adaptive_shared` 时，平台先扣除有界调度器预留，再对整套余额做
   max-min 公平起始分配；完成题释放的未用额度才能按真实进展续给 `budget_exhausted` 题；
4. 一题进入 `partial / budget_exhausted`、超时或失败只结束该 Session，后续题继续按自己的边界运行。

无论哪种模式，任何题都不能突破整套总预算；共享模式下还受单题倍率、最大续算次数、进展门槛和
未开始题公平保留约束。模型 director 只能建议下一波顺序，不能自行提高预算。

批量运行可直接使用声明式 campaign：

```yaml
schema_version: netsec.runtime_v3_competition_campaign/1
campaign_id: hosted-round-1
max_parallel: 2
wall_time_seconds: 7200
time_slice_seconds: 300
pending_retry_seconds: 30
scheduler:
  mode: model
  provider_from_task: task-01
  max_decisions: 8
  max_output_tokens: 600
limits:
  max_cost_usd: 1.00
  max_uncached_tokens: 10000000
  max_tool_calls: 2560
default_task_limits:
  max_steps: 96
  wall_time_seconds: 3600
  max_cost_usd: 0.12
  max_uncached_tokens: 1000000
  max_tool_calls: 256
budget_policy:
  mode: adaptive_shared
  max_continuations_per_task: 2
  continuation_fraction: 0.5
  max_task_multiplier: 2.0
  min_progress_gain: 1.0
tasks:
  - id: task-01
    task: tasks/task-01.yaml
  - id: task-02
    task: tasks/task-02.yaml
```

```bash
netsec competition --campaign campaign.yaml --sessions-dir runtime/competitions --resume
```

`limits` 是整套比赛的硬上限；`default_task_limits` 是每题默认边界。没有 `budget_policy` 时，预检要求
`sum(单题上限) + 调度器预留 <= 整套上限`。启用 `adaptive_shared` 后，总预算可以小于各题声明上限之和：
平台先计算公平起始额度并冻结到每个 Session，任务完成后只释放“额度减去实际用量”的余额。某题在
`partial / budget_exhausted` 后只有产生至少 `min_progress_gain` 的新可验证进展，且未超过续算次数和
以初始公平份额为基准的 `max_task_multiplier` 时，才有资格从已释放余额取得下一段有限额度。每次续算
按公平份额计算，不会按较大的单题声明上限一次性放大；余额不足以形成有意义的下一段时保留给后续波次。
无进展、无余额或达到边界的题保留真实 partial 结果。续算复用同一 Session、`run_id`、事件、证据和
workspace，不会重建已完成步骤。

每题有独立 Session、workspace、SQLite 与 artifacts；`--resume` 复用已完成 Session，并从暂停点恢复
未完成项。

调度采用轮转时间片：调度器先让所有题获得首轮时间片，再回到未完成题；宽限结束后仍只把
`partial / failed / cancelled` 视为终止。`time_slice_seconds` 到期发送协作式暂停，Session 在下一个安全
checkpoint 进入 `paused`，随后排到队尾等待下一次接续，不会因为“这一片没做完”被判失败。因时间片
暂停或外部 `pending` 而重新排队的时长在恢复时补回单题活动墙钟预算，因此排队等待不会偷走单题真正可用的执行时间；比赛总
`wall_time_seconds` 仍是不可补偿的硬截止。`pending_retry_seconds` 用于外部 Evaluator 已返回
`pending` 等情况，避免立即热循环，也保留后续接续机会。

这不需要用户逐题编排优先级。每个公平波次中所有未完成题至少获得一片执行机会；波次结束后，
调度顺序会根据平台可验证结果调整（官方确认结果、accepted verdict、accepted Evaluator 回执；
证据与 artifact 只做去重后的活动统计，claim 不单独加分，被拒绝的动作或失败工具会降权）。因此
模型继续负责“这题怎么解”，平台只根据真实进展安排
下一波先后，不会因为预置 benchmark 名称或隐藏答案偏向某题。存在比赛总 `wall_time_seconds` 时，
调度器还会自动收紧单片长度，让所有题尽可能在截止前获得首轮尝试，用户不必手工推算切片。

### 让模型担任 campaign director

多题 headless 运行推荐声明 `scheduler.mode: model`，让一个受约束的模型 director 读取持久进展摘要并决定
下一波顺序与切片长度。director 的 `continuation_weights` 只影响排序，不直接放大续算额。最小配置只需
一个 `scheduler` 块：

```yaml
scheduler:
  mode: model
```

省略 `provider_from_task` 时，系统选择第一个 OpenAI-compatible 任务 Provider；需要指定模型来源或使用更轻的
调度模型时，再补充 `provider_from_task` 与 `model`。常用边界：

| 字段 | 默认值 | 作用 |
| --- | --- | --- |
| `provider_from_task` | 第一个 OpenAI-compatible 任务 | 复用该任务的 Provider 配置与凭据，不需要复制密钥 |
| `model` | 复用任务模型 | 仅为 director 覆盖模型 ID |
| `max_decisions` | `8` | 最多模型决策次数；畸形输出和失败调用也计数 |
| `max_output_tokens` | `600` | 单次 JSON 决策输出上限 |
| `max_total_tokens` / `max_uncached_tokens` | 按任务规模保守推导 | director 自己的有限 Token 预算；与整套预算同时存在时计入预留 |
| `max_cost_usd` | 无整套成本上限时跟踪但不硬限；有成本上限时按 reviewed/explicit 价格推导 | director 自己的有限成本预算；与整套预算同时存在时计入预留 |
| `min_time_slice_seconds` | `15` | 允许 director 缩短切片的下界；上限始终是公平切片 |

director 只看不透明 task ID、尝试次数、活动时间、进展计数、最近状态/Evaluator 状态和有限预算，不接收题目原文、
模型输出、提交内容、隐藏答案或凭据。它只能返回下一波顺序和共享切片时长，不能修改 Scope、权限、能力包、模型、
执行环境、任务预算或终态。平台会把漏掉的题补回波次、拒绝未知 ID、把切片夹在安全范围，并在模型不可用、输出
非法或预算耗尽时自动回到持久进展排序，不影响比赛继续进行。

启用 `budget_policy` 时，可续算题会在摘要中携带 `continuation_eligible`、累计续算次数和自上次额度以来的
新增进展。director 可以把更有进展的题排在前面，但授权、额度计算、剩余池校验与同 Run 恢复全部由平台执行；
director 违规、超时或不可用时仍按确定性进展顺序分配。

每次决策写入 `<sessions-dir>/<campaign_id>.scheduler-decisions.jsonl`，result 中也记录策略、模型决策数、降级数
与用量。若整场设置了 `limits.max_cost_usd`，该 Provider 必须有显式 `pricing` 或仓库 reviewed pricing；
无法计价会在启动前拒绝，而不是把 director 调用当作免费。静态模式要求整套上限覆盖“各题上限之和 +
director 预留”；共享池模式先扣 director 预留，再把余额按公平策略分配给任务。

一条模型或工具调用若正在阻塞，暂停只能在调用返回后的安全点生效；最终仍有单题硬墙钟、总
wall deadline 和子进程终止作为兜底，因此单题不会无限占用调度器。

### Provider 故障与自动委派

Campaign 默认启用按 Provider/model 分组的共享熔断器。429、5xx、超时和短暂连接失败在
`provider_recovery` 阈值内退避；当熔断打开时，同 Provider 的新任务不会继续启动，冷却时间
尊重 `Retry-After`，恢复时只放一个 half-open 探测任务，成功后恢复整波并发。可恢复失败保留
Session、workspace、事件、预算和同一 `run_id`；401/402/403 立即诚实失败。熔断状态和每次
暂停/探测写入 `<campaign>.provider-circuit.jsonl` 与 Campaign 结果。

自动委派不再在每次预算续算时无条件发生。任务声明 `auto_delegate_role` 后，只有官方 Evaluator
明确 rejected、连续失败达到停滞门槛或存在竞争性证明分支时，平台才启动一次 12% 剩余额度的
有界子 Agent。回执记录新证据/artifact 数量、子实例成本、单位新证据成本和是否产生有效贡献；
没有贡献时不会在后续续算中继续自动拨款。

## 预算耗尽后的接续

当单个 Web Run 进入 `partial / budget_exhausted`：

1. 在 Run 详情或 Agent Chat 侧栏点击“补充预算并继续”；
2. 按当前上限追加一个或多个有限预算值；
3. 提交后在同一 `run_id` 上恢复执行，已用额度、历史和证据保留，不重跑已完成步骤；
4. 每次扩展记录 `previous`/`effective` 和恢复事件，属于显式操作员授权，不修改项目/会话默认值。

相关 API：`POST /runtime-v3/runs/{run_id}:resume`，请求体可携带新的上限字段与 `reason`。实现合同见
[预算扩展设计](../design/runtime-v3-operator-budget-extension-design.md)。

批量 headless campaign 若声明 `budget_policy.mode: adaptive_shared`，同一机制会由平台在总预算与策略边界内
自动执行；每次自动续算仍写入同一 `budget_extensions` / `RUN_RESUMED` 审计链，并在 campaign result 记录
进展增量、上一额度、实际追加量、新额度和池余额。

## 常见失败

- **模型未配置**：检查 Provider、模型名与认证环境变量是否在进程或 Secret Store 中可见；
- **连接测试失败**：核对 Base URL、API Path、代理、证书与限额；
- **超出预算**：先在运行详情补充预算，必要时再调整项目允许上限；
- **模型不在项目允许集合**：在项目资源/模型策略中先加入该模型，再从会话或 Run 选择。

