# ADR-0004 Task-Solving Harness 与 TaskBoard 边界

## 状态

已确认，适用于 V3.2.0 任务求解合同冻结；实现与 live A/B 结果记录在路线图与审计账本。

## 背景

V3.1.5 的执行内核、事件溯源、预算账本、证据/Evaluator 和产品面已经稳定，但求解层仍是单根长
ReAct 循环。受控 benchmark 观测表明，单纯增加工具或 Prompt 无法稳定解决以下问题：方向生成与
执行耦合、单题并行不足、上下文膨胀、确定性领域知识无法参与调度、预算截停位置错误、以及缺少
同条件 A/B 数据面。

ARTEX、Cairn、PentAGI、Strix、D-CIPHER、LingXi、HackSynth、RedAmon 等项目的共同抽象是
Planner–Dispatcher–Worker、持久化状态图、有界上下文、确定性领域扩展和独立验证。V3.2 采用该
抽象，但保留 NetSec 自己的事件、证据、预算、官方 Evaluator 和产品边界。

## 决策

1. **主线**：NetSec V3.2 定位为可验证、预算感知、可恢复的任务求解运行时，不以“功能拼盘”
   或单纯工具数量作为能力目标；
2. **单一真值**：Run 事件流是执行真值；EvidenceLedger/ProofGraph/Judge/官方 Evaluator 拥有
   证据、Claim、Verdict、Finding 与完成权威；TaskBoard 只拥有 Goal/Fact/Intent/Hint/Lease/
   WorkerTrace，并引用证据/判定 ID；TaskBoard 更新与 Run 事件追加在同一 SQLite 事务中完成；
3. **权限矩阵**：Campaign Director 只排跨题顺序/时间片；Planner 只生成 Intent；ChainPerceptor
   只产生确定性线索；Dispatcher 只在 ExecutionBudgetLedger 内排序、租约、预留预算；Worker 只
   执行一个 Intent；Judge/官方 Evaluator 才拥有完成与 Finding 权威；
4. **事实信任等级**：ObservedFact/DerivedFact 才能解锁确定性链；Hypothesis 只能成为待验证
   Intent；NegativeFact 必须带来源/代次/重新打开条件；Finding 必须经过证据闭包与官方验证；
5. **并行安全**：单题并行只用于只读/侦察/独立假设分支；mutating/unknown Intent 必须持有目标
   锁、在隔离副本运行或串行执行；未知副作用按 mutating 处理；简单任务走单 Worker 快路径；
6. **租约与恢复**：Intent 使用 TTL=300s、heartbeat=30s、单调 fencing token、最大默认尝试 2 次；
   过期/撤销/被取代的租约和旧目标代次写回必须拒绝；
7. **预算优先**：Planner/Adviser/Reflector 默认预算上限为 task 的 15%（硬上限 25%），
   单 Intent 默认不超过 task 的 35%；quiet mode 下无变化不调用辅助模型；PUCT/UCB 只在真实
   跨轮数据校准后启用；
8. **兼容与演进**：Task-solving 通过 `TaskSpec.metadata["task_solving"]` 显式启用，默认关闭；
   V3.2 读者兼容 V3.1.5 事件/数据库；V3.1.5 二进制不承诺读取 TaskBoard-enabled Run；
   新表/新事件只做 additive migration；不得在 Kernel/Judge/前端写 benchmark 特判。

## 选择原因

- 直接复用 V3 已验证的 Kernel、事件、预算、证据和靶场生命周期，避免推翻已有能力；
- 将“方向生成”和“工具执行”分开，才能实现有界上下文、并行 Worker、确定性链和可审计租约；
- 明确状态所有权与权限矩阵，避免 TaskBoard、ProofGraph、EvidenceLedger 之间产生双真值；
- 先完成单 Worker 快路径和只读并行，再根据同条件 A/B 决定是否增加更复杂的调度/搜索算法，
  降低架构成本和“假优化”风险；
- 保留官方 Evaluator 作为唯一成绩来源，防止模型自述、Planner 评分或 Worker 摘要污染结果。

## 考虑过的替代方案

- **只增强单根 ReAct 循环**：实现成本低，但无法解决单题并行、上下文膨胀和持久 Intent；
- **完全照搬 ARTEX 双图/Go 单体/PostgreSQL**：会重复已有事件与产品基础设施，并引入不必要的
  运维成本；
- **直接实现 PUCT/MCTS/证明搜索**：缺少可靠进展标签和基础闭环验证，容易把未校准评分当奖励；
- **让 Planner/Worker 直接写证据/Claim**：会破坏 V3 的证据和官方 Evaluator 权威；
- **允许多个 Worker 并行修改同一靶场**：会产生竞态、不可逆副作用和清理失败，不能作为默认策略。

## 影响与限制

- V3.2.0 先冻结合同和 TaskBoard/Lease/Store，V3.2.1 才实现 Planner–Dispatcher–Worker 垂直切片；
- Planner/Adviser 和并行 Worker 会增加调用与 Token 开销，必须通过预算上限、quiet mode 和
  A/B 证明净收益；
- 领域链规则必须由能力包维护，并通过 guard/holdout 防止 benchmark 特判和隐藏答案泄漏；
- 任何能力提升结论必须来自同模型/同题目/同预算/同墙钟 A/B，且以官方结果为准。

## 后续

按 [V3.2 blueprint](../design/v3.2-task-solving-harness-blueprint.md) 的 V3.2.0–V3.2.5 路线推进；
首先实现 TaskBoard 事务、Intent/Lease 合同和 feature flag，再实现单 Worker 快路径与有界并行。
