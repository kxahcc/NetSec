# ADR-0002 可验证进展预算调度与远程靶场恢复

## 状态

已确认，适用于 Runtime V3.1.3。

## 背景

V3.1.2 已有公平波次、共享预算、有限续算和模型 Director，但进展主要来自事件计数，未区分
官方确认、重复提交和噪声；外部动态靶场的 start/stop、地址代次和重置也主要依赖模型按 SP
自行调用。两者都会在长时限、多题、低预算的评测中造成错误放弃、预算浪费或目标状态混淆。

## 决策

1. 保留单一 `CampaignBudgetPool`；新增 `verified_progress` 策略，以 durable 事件计算进展、
   归一化成本和有界 Beta 后验优先级，首轮公平预算不可被续算挤占。
2. 模型 Director 只排序与选时间切片，平台拥有续算门槛、大小、总池和终态。
3. 总预算有余额且出现新的可验证进展时才自动续算同一 Run；无进展、重复信号、事件信号损坏
   或预算无余额时保持 truthful partial。
4. 外部动态靶场通过通用声明式生命周期合同管理，使用单调 generation、地址 lease、幂等
   start/stop、超时对账、reset 和 ready/readback 证明；Kernel 不写 benchmark 名称分支。
5. 代价更高或不可恢复的状态必须先停止 mutation，进入 unknown/blocker 或完成可证明 reset；
   旧代次证据不得静默绑定到新地址。

## 选择原因

- 在不推翻现有 Runtime V3 边界的前提下，把“为什么续算”变成可审计数据问题；
- 首轮保底、总池上限和单题上限同时存在，避免难题独占预算或简单题被饿死；
- 远程生命周期从提示词约定提升为平台状态机，能减少 503、IP 复用和破坏后无法继续的问题；
- 可重放、可消融、可离线故障注入，适合后续在 3.1.5 做同模型同预算 A/B。

## 其他考虑过的方案

- 每题固定更高预算：简单且不会误导，但总预算下会浪费在无进展题上，否决；
- 让模型直接决定追加多少预算：灵活但不可审计且容易被奖励黑客利用，否决；
- 为 TSecBench 在 Kernel 中写专用 start/stop/reset 分支：会破坏领域边界，否决；
- 仅用最近消息/模型自述估计进展：无法复现且容易把噪声当进展，否决。

## 影响与限制

- 自动续算不会超过操作员冻结的总预算和单题上限；没有可用余额时仍会得到 partial。
- 初始事件权重是透明的保守先验，不是已经由大规模竞赛验证的最优策略；3.1.5 需要用真实
  benchmark 记录进行校准。
- 外部生命周期合同只降低已知动态平台风险，不能替代平台自身的权限、限流和资源配额。

## 相关实现

- `services/cli/netsec_runtime_v3_cli/competition_progress.py`
- `services/cli/netsec_runtime_v3_cli/competition_budget.py`
- `services/cli/netsec_runtime_v3_cli/competition_campaign.py`
- `services/cli/netsec_runtime_v3_cli/competition_scheduler.py`
- `services/cli/netsec_runtime_v3_cli/external_target_lifecycle.py`
- `services/cli/netsec_runtime_v3_cli/headless_target_lifecycle.py`
- Headless Runner 与 root-only `target.lifecycle.reset` capability composition

## 后续变更及替代关系

若后续引入学习型调度器或证明义务搜索，仍需保留本 ADR 的事件来源、预算所有权、代次安全和
失败诚实性；任何改变这些约束的设计必须新增 ADR 并补 fail-first 测试。
