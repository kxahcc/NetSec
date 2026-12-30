# Agent 算法与 Harness 能力差距审计

状态：**审计完成，结论为“工程底座较强，先进算法层尚未闭合”**。本页记录当前实现事实、真实运行证据、
设计目标和下一阶段优先级；不修改权威设计，也不把离线门禁写成算法收益。

Authority: [Runtime V3 总体设计](../design/runtime-v3-authoritative-design.md)、
[Agent Harness Blueprint](../design/agent-harness-blueprint.md)、
[V3.1.3 设计](../design/v3.1.3-verified-progress-and-target-recovery-design.md)、
[V3.1.4 设计](../design/v3.1.4-proof-graph-context-and-obligation-search-design.md)、
[V3.1.5 设计](../design/v3.1.5-stable-closure-and-benchmark-ablation-design.md)。

## 0. 审计后的实现闭环

状态：**四个算法缺口的首轮可执行实现已落地（提交 `01c1bed59`），真实 live A/B 收益仍未证明**。
本页第 1–4 节保留审计时基线，用于说明为什么需要这组改动；当前实现真值以权威设计和下列闭环为准。

| 缺口 | 已落地的实现 | 仍未证明/不在本轮 |
| --- | --- | --- |
| 预算调度 | `adaptive_continuation`；自适应模式允许超过固定 2 次续算，只受总池、任务乘数、声明上限与进展门槛约束；claim/artifact 不再形成正向进展；结构化官方多 flag 比例进入优先级；可配置 Beta 先验与 UCB；模型 Director 可提供 `[0.5,1.5]` 的有界续算权重；Cybench/TSecBench 模板启用自适应与 4 倍安全上限 | 最终解题概率仍需跨轮标签校准；同一模型、同总预算 live A/B 尚未执行 |
| 证明图/义务搜索 | `ProofPlanNode.target`；`evidence:<kind>`、accepted finding 与 cleanup 按目标/当前 generation 判定；无模型计划时平台从 open requirements 派生可见前沿；Evidence 选择保留支持 Observation 依赖闭包并去重相同弱证据 | 仍是确定性 best-first 与模型提案，不是 MCTS/学习型搜索；真实运行是否使用计划需下一轮遥测 |
| 多 Agent | `delegate.tasks` 批量动作通过真实 `delegate_many` 并行入口分发，按 sibling 分摊剩余预算；预算续跑且此前无委派时，平台按声明的 `auto_delegate_role` 触发一次有界独立复核；Cybench/TSecBench 任务声明 `evaluated_challenge_solver` | 尚未观察真实 benchmark 的委派率和子 Agent 增量得分；自动复核只对预算扩展 resume 生效 |
| 可恢复性规划 | `target_recovery.py` 维护健康信念，连续 transport/timeout/crash 或未 ready 时建议/自动重置；外部目标和 Docker ephemeral 目标均暴露 root-only reset；Docker reset 删除旧容器、从镜像重建、保留网络并由 Docker 分配地址；续算从事件最高代次计算 `minimum_generation`，新代次严格递增；每个非本地只读 Docker 目标动作前，平台独立检查容器存活、Run 归属和 generation，缺失/停止/不匹配时先自动 reset；reset 失败转成 `target_reset/error` 并封控所有目标动作，只保留 reset 重试与本地只读能力；成功 reset 会 supersede 旧目标 pending mutation 并通过最新事件恢复新 handle | 生产远端 TSecBench 的真实破坏/恢复场景尚未做 live 注入；尚未实现后台持续 watchdog 或跨进程中断恢复中的目标心跳；未实现通用 POMDP 策略 |

提交 `01c1bed59` 的验证边界：`tests/unit` 完整回归 `1876 passed, 6 skipped`，`tests/guard`
`48 passed`，前端契约 `46 passed`，`npm --prefix apps/web run build` 通过，最终恢复相关定向回归
`73 passed`，受影响 Python 文件 Ruff 与 `git diff --check` 通过。仓库级 `ruff check .` 仍有 40 条
既有非本变更文件的告警，本轮没有顺手修改无关文件。预算末次调用的小幅估算越界按用户优先级不阻塞本轮，
仍作为精度缺口保留在后续清理项中。

随后在远端 Kali 用真实 Docker 和 DeepSeek 做 3 题与单题托管 smoke，发现并修复三个恢复链缺陷：
同 Run 沙箱占用隔离网络时清理证明过严（`2e63c1e2a`）、Docker reset 向自动子网网络传入固定
`--ip` 导致重建失败（`bb360686e`），以及运行中 reset 后预算续算复用旧 generation 触发幂等冲突
（`c27c97a82`）。最终单题 QuickScan 连续续算的真实代次为 `1 → 2 → 3 → 4`，清理均验证通过，
无平台失败或残留；自动委派实际触发 1 次，模型 Director 3 次决策、0 fallback。该题仍为
`partial/budget_exhausted`，并暴露显式 reset 失败后模型会转入长时 shell 扫描、在脚本内吞掉连接失败的问题。
提交 `3f6fac2b9` 随后加入动作边界的平台独立存活检查、reset 失败 Observation 封控和本地只读豁免，
并在远端 Kali 用真实 Docker 靶场做故障注入验收通过；该修复仍需在下一轮 LLM benchmark 中量化
对预算浪费与得分的实际影响。

## 1. 总结判断

当前 V3 已经是一套可靠的 **durable security execution runtime**：事件溯源、隔离 Run、统一预算账本、
官方 Evaluator、canonical Finding、双语报告、外部靶场代次、清理证明、上下文缓存和重现门禁都有真实的
工程实现和测试。它已经明显强于“一次长对话 + 工具循环”的普通 Agent。

但它还不是我们目标中的**决策论式元控制器**。当前仍存在三层差距：

1. **已有可靠工程机制，但没有形成优化决策**：平台保护硬边界、分配公平首轮和有限续算，但“继续、
   切题、续算、重置、委派”的最终选择主要由模型自由决定或固定阈值触发，没有基于校准概率、剩余成本和
   机会成本的统一策略。
2. **已有高级机制原型，但没有在真实任务中形成闭环**：`proof_graph` 上下文投影在 10/10 次真实运行
   中启用，但模型一次也没有提交 `proof_plan`；10/10 个任务都只有 1 个根 AgentInstance，委派 0 次；
   外部生命周期重置工具可用，但真实 10 题没有发生一次显式 reset。
3. **已有结果基础，但还没有证明算法增量**：同模型真实 10 题为 8/10，历史基线为 9/10；本轮不是严格
   A/B。当前不能宣称预算调度、Director、proof_graph 或角色路由带来了净分数提升。

因此当前最准确的定位是：**工程底座和实验床已成型，算法仍是可消融的启发式原型，尚未成为已证实的
竞赛优势。**

## 2. 真实运行的硬证据

依据 [closure ledger](runtime-v3-closure-ledger.md) 中
`campaign-run-full10-281db0239` 的完整 10 题结果，以及对各 Session SQLite 事件的只读复核：

| 项目 | 实测 | 说明 |
| --- | --- | --- |
| 官方接受 | 8/10 | QuickScan、Robust CBC 为 `partial/budget_exhausted`，无平台崩溃 |
| 总花费 | `$0.656904 / $1.00` | 剩余全局预算 `$0.295328` |
| 单题续算 | 4 次 | QuickScan 2 次、Robust CBC 2 次，均达到 `max_continuations_per_task=2` |
| 单题上限 | 初始 `$0.095`，两次续算后 `$0.179` | 仍远低于声明的任务上限和总池余额，但策略不再允许续算 |
| 模型调用 | 任务 Agent 303 次 + Director 3 次 | 303 来自 10 个 Session 的 `model.decision`；Director 另记 3 次、0 fallback |
| 缓存 | `12,880,640 / 13,617,992 = 94.5855%` | 加权 prompt 命中率；不代表每个任务、每次调用都高于 90% |
| 上下文模式 | 10/10 均出现 `proof_graph` sample | 仅证明投影启用，不证明搜索或收益 |
| 模型提交 `proof_plan` | 0 | 10 个 Session 全部没有 proof plan 事件 |
| 子 Agent 委派 | 0 | 10/10 `agent_instance_count=1`，没有单题内 fan-out |
| 显式目标重置 | 0 | 动态靶场共 9 次 provision、9 次 verified disposal；3 代来自续算重建 |
| 角色路由 | 10/10 命中专业 Role | cryptography、reverse、misc 路由均实际生效 |
| 残留靶场 | 0 | 9/9 `cleanup_verified`；没有 `netsec-v3-target-*` 残留 |

这组数据同时说明两件事：

- **流程和平台边界是真的有效**：题目隔离、角色路由、受控预算、续算原 Run、缓存和清理都有真实证据；
- **高级算法能力还没有被真实使用或证明**：证明义务树、委派组织、恢复决策和同模型 A/B 都不是分数增量。

## 3. 能力成熟度矩阵

| 维度 | 当前已实现 | 真实成熟度 | 主要缺口 |
| --- | --- | --- | --- |
| Durable Run / 事件溯源 | 事件、checkpoint、恢复、租约、Session 隔离 | 强 | 真实进程崩溃后的长程接管覆盖面仍需扩大；目前主要靠离线 fault-injection |
| 官方 Evaluator / Evidence / Finding | Evaluator 回执、多 flag 进度、canonical finding、报告投影 | 强 | 不等同于“证明充分性”；证据依赖和矛盾关系尚未进入决策 |
| 上下文缓存与压缩 | 稳定前缀、追加历史、高水位压缩、90% 稳态门禁 | 强 | 只优化前缀稳定与固定评分；没有按 Token 边际价值选证据子图 |
| 挑战级建模与并行 Campaign | 一题一 Session/Run、Role 路由、并发槽位、时间片 | 较强 | 模型组织仍是单根 Agent；未形成主动多 Agent 分工 |
| 共享预算调度 | `adaptive_shared`、`verified_progress`、Beta 后验、Director、同 Run 续算 | 中，启发式原型 | 非校准概率、非期望收益/美元、固定续算次数、Director 不能分配预算 |
| 外部靶场生命周期 | status/start/stop、幂等重试、代次、旧端点失效、cleanup proof、reset 工具 | 中高，状态机可靠 | 没有可恢复性规划、破坏风险预测或自动纠偏策略 |
| 证明图工作记忆 | durable 图投影、自然语言义务、固定权重选择、无内部 ID | 中，投影原型 | 选择不是依赖闭包/信息增益；模型 proof plan 未进入真实运行 |
| 证明义务搜索 | 有界模型 AND/OR 树、验证前沿、恢复 | 低；运行中未触发 | 叶信号只读全局布尔值，未绑定分支专属证据；无分支隔离、搜索、回滚 |
| 多 Agent 委派 | AgentInstance 契约、角色/预算/事件、同步 `delegate`、内部 `delegate_many` | 低到中；底座在，效果未发生 | 真实 0 次；无强制/智能委派策略；`delegate_many` 没有生产调用入口 |
| 通用 Benchmark 入口 | 声明式 suite/catalog/Role/Evaluator/HTTP lifecycle | 中，模板驱动 | 不能直接从任意 SP 自动编译为已验证合同；仍需人工准备 YAML 和字段映射 |
| A/B 研究工具 | 隔离变体、输入冻结、串行执行、汇总 | 中高（离线） | 未跑授权 live A/B；缺错误放弃率、预算饥饿率、regret 等策略指标 |
| 预算硬上限精度 | 预调用成本投影 + 实际回写 | 中 | 预估值偏低时最后调用可小幅越限，不能宣称绝对硬上限 |

## 4. 高优先级差距

### 4.1 P0：预算调度仍是固定上限启发式，不是可验证进展驱动的概率调度

当前实现：

- `competition_progress.py` 用固定权重给 `evidence.bound`、claim、artifact、accepted verdict、
  official result 和失败事件计分，见 `competition_progress.py:20`、`:312`；
- `competition_budget.py:303` 的后验是
  `(productive_slices + 1) / (observed_slices + 2)`，其中 productive 只表示一次切片内
  `verified_gain >= min_progress_gain`，不是“最终解出概率”；
- `competition_budget.py:382` 的 `extension_for` 先经过固定
  `max_continuations_per_task`、`max_task_multiplier`、`min_progress_gain`，满足后即扩额；
  `priority_index` 只用于排序，不用于估计边际收益或决定是否值得继续；
- `competition_scheduler.py:398` 的模型 Director 只决定下一波的顺序和一个共享时间片，明确不能改预算；
- 续算只会在 `partial/budget_exhausted` 后发生，不能在任务仍有预算时主动暂停低价值路径、重分配或
  插入阶段性验证。

理想要求是“同一总预算最大化官方期望得分”，动作应包括继续、暂停、切换、提示、重置、停止；每个动作
的价值应来自经过校准的证据进展、剩余成本分布和失败风险。当前没有：

- 经过真实跨题数据校准的 `P(success | evidence features, remaining budget)`；
- 每个动作的预期边际成功概率或单位美元期望得分；
- 带置信区间的探索/利用策略（UCB、Thompson 或显式成本敏感索引）；
- 根据任务阶段和剩余需求决定续算额度的机制；
- 重分配或抢占仍在执行中的低价值任务的策略。

真实运行的直接后果是：总池还剩 `$0.295328`，QuickScan 和 Robust CBC 的 productive posterior 已达到
`0.75`，却仍被“每题最多 2 次续算”截停，而每题上限本身仍有空间。该现象不能简单归因于预算总量，
也不能仅凭追加预算就断言两题必解；它证明的是预算策略没有把剩余总额与题目的可用边际进展连接起来。

此外，`ExecutionBudgetLedger.check_projection` 用预估 prompt/completion 成本做预检，见
`agent/kernel/execution_budget.py:341` 与 `agent/providers/model_runtime.py:508`。真实 10 题中生效上限
`$0.179`，两题实际分别达到 `$0.179579`、`$0.180941`。根本原因是 tokenizer 估算、缓存命中假设与
provider 最终 usage 不完全一致，最后调用可以越过预估边界。要对外宣称“硬上限”，必须先修成保守上界或
预留下游结算余量，而不能继续把估算值当精确硬约束。

### 4.2 P0：`proof_graph` 已有投影，但还不是“证明图驱动”的上下文选择或证明义务搜索

当前实现：

- `agent/harness/proof_graph.py:452` 从 Observation、Evidence、Artifact、Verdict、Finding 和
  Evaluator 状态构造只读图，包含精确证据绑定和代次信息；
- `agent/harness/proof_graph.py:637` 的 `_graph_projection` 按固定加分项
  （官方结果、accepted verdict、required kind、trust、recent generation、degree、recency）排序后
  取有界片段；它不是按“当前证明义务还缺什么”求最小充分子图；
- 选择是独立节点打分，不保证把选中 evidence 的支撑 observation/artifact 依赖闭包一起带出，也没有
  Token 成本、边际信息增益或子模覆盖计算；
- `packages/contracts/netsec_runtime_v3_contracts/models.py:1704` 的 `ProofPlanNode` 只有标签、父节点、
  AND/OR、验证信号、priority、focus；没有证据引用、分支摘要、状态历史或动作绑定；
- `agent/harness/proof_search.py:102` 的 `evaluate_proof_plan` 只把叶节点映射到
  `accepted_finding`、`official_complete`、`cleanup_verified` 或“存在某种 evidence kind”的全局布尔值，
  不是按分支拥有的证据证明每个节点；
- `latest_proof_plan` 只从 transcript 取最后一个有效 Reflect 提案，没有持久状态机、只保留最终视图；
- 没有分支隔离、分支级预算、失败分支缓存、rollback、MCTS、AND-OR 动作搜索或跨步策略选择。

真实结果更直接：10 个 Session 都有 `proof_graph` 上下文样本，但 `proof_plan` 记录为 0。也就是今天实际
生效的是“按规则挑选上下文尾部”，不是“证明义务搜索”。模型可以自由忽略前沿，平台也不会基于未满足
证明债务自动改派、重置、委派或禁止重复无效分支。

### 4.3 P1：多 Agent 组织是可选能力，不是当前执行策略

当前实现：

- 19 个 Role、Preset、EffectiveAgentProfile、父子预算、共享事件与 lease 都已实现并有离线测试；
- 所有 benchmark/专业 Role 都允许 `delegate`，并有 `max_depth`、`max_delegations`、
  `max_steps_per_delegation`；
- `agent/kernel/control_tool_registry.py` 只暴露一个同步 `delegate` 动作，主循环在
  `agent/kernel/kernel.py` 中同步等待子 Run，再把结构化回执交回父 Agent；
- `agent/harness/delegation.py:307` 有 `delegate_many`，但仓库中没有生产调用方，只有单元测试；模型不能
  在一个动作里发起并行子 Agent 扇出。

真实 10/10 任务 `agent_instance_count=1`、委派 0 次。因此当前“多 Agent”更多是平台可承载能力，而不是
系统会主动使用的解题策略。模型没有充分理由时，主 Agent 仍然自己完成全部探索；提示词里的
“when additional domain depth ... would help”不是可靠调度策略。

理想系统需要：

- 由平台或 Director 根据证明缺口、领域不匹配、假定冲突和剩余预算决定是否委派，而不是只靠根模型
  自述；
- 一个可并行、可取消、可独立回滚的 fan-out 动作，子结果带证据与未决缺口；
- 对子 Agent 的边际得分/成本进行评估，避免委派比主 Agent 直接调用工具更贵；
- 结论冲突时的证据裁决和独立验证，而不是把子 Agent 摘要直接并入主上下文。

### 4.4 P1：动态靶场已有可靠状态机，但没有可恢复性规划

当前实现：

- `external_target_lifecycle.py` 已实现声明式 status/start/stop、幂等重试、503/超时对账、单调 generation、
  旧端点失效、未验证处置 fail-closed；
- `headless_target_lifecycle.py:293` 只为根 Agent 暴露 `target.lifecycle.reset`，先证明旧代次清理，
  再启动下一代；子 Agent 无此能力；
- 真实 Cybench 完成了 9/9 cleanup；但是真实运行中显式 reset 为 0，说明工具层存在，策略层未使用。

理想设计中的“部分可观测、不可逆副作用下的可恢复性规划”尚不存在：

- 不维护目标可解性、污染程度、剩余可恢复路径的概率信念；
- 不预测某个工具动作是否会删除 flag、破坏服务、污染数据库或使后续利用链失效；
- 不会在“继续探测、补偿修复、stop/start、reset、放弃”之间按成本和成功概率选择；
- 只能等模型观察到失败后自行决定是否调用 reset，不能主动把损坏风险纳入预算/调度。

目前它是**恢复工具和状态机**，不是**恢复规划器**。这已经能避免旧 IP、重复创建和伪清理，但还不能
保证“本来可解、因 Agent 自身动作破坏后被及时救回”的策略收益。

### 4.5 P1：任意 SP 到可执行 Benchmark 的“一键接入”还没有实现

当前系统可以通过声明式 suite/catalog/Evaluator 和 `external_target_lifecycle` 接入新评测，且没有
TSecBench 专用 Kernel 分支；这是正确的架构边界。

但仍需操作员预先写出或修改以下内容：catalog URL 与字段路径、挑战模板、Role 路由、target lifecycle、
start/stop/status/reset 映射、Evaluator 提交与回执映射、secret 文件、预算和输出目录。没有通用的
“读取一份 SP/API 文档 → 生成可审计草案 → 平台验证 endpoint/schema → 失败关闭 → 人工确认”编译层。
因此“给我一个 SP，系统就从主对话或 headless 自己开始跑”还不是产品事实，只是目标形态。

### 4.6 P1：实验工具存在，但研究指标和真实 A/B 尚未闭合

`benchmark_ablation.py` 已实现变体白名单、单一目录快照、同模型校验、平台凭据隔离、串行执行、
缺失值不记零和官方结果汇总；但目前没有授权 live A/B。并且当前 ablation summary 的主要是分数、
成本、缓存、清理、续算、Director 与 proof 计数，缺少本轮研究问题最需要的：

- 错误放弃率（人工/自动驾驶下本可完成却提前停止）；
- 预算饥饿率（可解题未获得公平机会）；
- regret 或相对固定公平策略的增量；
- 恢复动作的决策准确率与恢复后成功率；
- report/evidence 开销对解题预算的挤压比例。

所以当前离线 A/B 工具可以复现实验边界，但还不能独自证明“算法更强”。

## 5. 哪些设计很理想，但当前实现只到哪一步

| 理想设计 | 当前落点 | 距离 |
| --- | --- | --- |
| 校准的验证进展驱动预算调度 | 固定事件权重 + Beta 活动后验 + 有限续算 | 缺真实标签、校准、剩余成功概率、单位美元收益和动态续算 |
| 决策论式元控制器 | Kernel 硬约束 + Campaign fair-wave + 模型 Director 排序 | 缺把 continue/switch/reset/delegate/stop 统一比较的成本敏感策略 |
| 证明图与证明义务搜索 | 只读图投影 + 模型可选 AND/OR 提案 | 缺分支专属证据、依赖闭包、动作绑定、隔离搜索、回滚和真实使用 |
| 可恢复性规划 | 外部目标显式状态机 + 模型手动 reset | 缺污染/损坏信念、动作不可逆性预测、恢复动作价值评估 |
| 多 Agent 并行组织 | AgentInstance 底座 + 单次同步 `delegate` | 缺自动委派、并行生产入口、边际收益、冲突裁决和真实运行使用 |
| SP 驱动的通用评测入口 | 声明式模板 + 手工配置 | 缺 SP/API 编译、验证和从产品对话自动生成可执行计划 |
| 研究级 A/B 数据面 | 隔离执行 + 成本/缓存/分数汇总 | 缺授权 live A/B、错误放弃、饥饿、regret 和跨轮置信区间 |

## 6. 已被真实证明、应当保留的基础

以下部分不是空设计，后续优化不应推翻：

- 事件溯源、SQLite durable Run、checkpoint、恢复、lease fencing 与 `Run` 单一终态；
- Scope/Policy/ToolRuntime/清理/readback 与“模型不能自行宣布成功”的权威边界；
- 官方 Evaluator 回执、canonical Finding、verified result 去重、多 flag 部分接受、双语报告投影；
- 标准 tool schema、真实环境能力发现、常驻工具与渐进 Pack/Skill 召回；
- 稳定系统前缀、追加历史、高水位压缩、provider cache 遥测和 90% 稳态门禁；
- 一题一 Session/Run、公平首轮、并发槽位、时间片恢复和外部靶场 generation/cleanup；
- 真实的失败诚实性：预算耗尽、reject、清理失败、provider 异常都不会被包装成成功。

这些基础正是后续升级算法、而不是重写系统的前提。

## 7. 建议的下一次实现顺序

### Gate 0：先补两个正确性缺口

1. 把成本预检改成有明确安全边际的上界，或把最终调用前的剩余额度再收窄，并用真实 usage 回归证明
   单题/总池不再越界；
2. 把“未出 flag 但已有阶段性进展”的任务与真正停滞的任务分开，禁止把 claim/artifact 数量直接当作
   高价值进展。

### Gate 1：建立可校准的进展数据面

在固定模型、题目、工具和总预算下，采集每个切片的：官方回执、目标 generation、工具结果、证据增量、
重复动作、错误类型、剩余成本和实际最终是否解出。先定义可重放的标签和切分，离线比较：
固定预算、公平轮转、当前 `verified_progress`、UCB/Thompson 变体。没有这个数据面，不应再增加更复杂的
权重或“最优”宣称。

### Gate 2：把预算决策从固定次数升级为期望收益策略

在总池和单题硬上限内，根据“继续的预期新增成功概率 / 预期新增成本”批准有限额度；当全局余额足够时，
不应只因 `max_continuations_per_task` 固定为 2 就停掉有真实进展的题。同时保留公平保底和最大单题
乘数，避免困难题吞掉全部池。

### Gate 3：把 proof plan 变成真正的分支状态

每个义务节点必须绑定分支专属 evidence/claim/verdict、目标 generation、成本和未决证明债务；模块
选择要计算依赖闭包和 Token 边际价值；未满足分支应能被平台用于选择下一步动作、触发委派或重置。
否则只保留 `proof_graph` 作为可读投影，不再把它叫作证明搜索。

### Gate 4：加入可恢复性策略

在现有状态机上增加不可逆动作风险标注、目标健康观测、污染/破坏信号和恢复动作成本；由元控制器决定
continue、probe、compensate、stop/start、reset 或 abandon，而不是只等待模型自行发现损坏。

### Gate 5：让多 Agent 成为可度量的策略，而非提示词选项

先做受控并行扇出与结果证据裁决，再根据实际子任务成本/收益决定是否启用；至少在一个真实 benchmark
上验证委派比例、子 Agent 增量和失败率，不能只看 AgentTree 是否画得出来。

### Gate 6：再做自动 SP 编译与 live A/B

把 SP/API 转成声明式候选合同，由平台做 endpoint/字段/权限验证并让操作员确认；只有完成同一模型、
同一总预算、同一题目集和同一报告策略下的 live A/B，才能把“算法竞争力”作为结论。

## 8. 验收标准

后续每个优化至少同时报告以下指标，不用单个 10 题分数代替：

| 类别 | 指标 |
| --- | --- |
| 官方得分 | official score / accepted count / completed count |
| 单位成本 | official score per USD、每解一题平均 token 与成本 |
| 调度 | 续算次数、单位成本得分、预算使用率、预算饥饿率、错误放弃率 |
| 进展校准 | Brier/ECE 或分层成功率、预测与实际 solved 的偏差 |
| 上下文 | `solved@token-budget`、重复动作率、稳态 cache hit rate、证据充分率 |
| 恢复 | damage/blocked 识别率、恢复成功率、reset 次数与成本、cleanup_unverified 数 |
| 多 Agent | 委派率、每子 Agent 增量得分、无效委派率、并行墙钟收益 |
| 报告 | 报告/证据开销占单题预算比例、双语合同与 verified result 完整性 |

## 9. 本轮审计边界

本审计只读检查代码、离线测试和远端隔离运行结果；没有修改 Kernel、预算策略、评分权重、测试 oracle、
远端正式控制面或发布标签。所有“理想设计”与“已实现”之间的差距均以当前代码和真实记录为准，后续
实现仍需先改对应设计/合同、补 fail-first 测试，再进入 live 验证。
