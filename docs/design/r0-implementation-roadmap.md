# NetSec Agent V3 R0 收口与实施路线追踪

状态：**当前执行路线与状态表**。本文件只维护当前路线、依赖、任务状态和下一门禁；
提交号、门禁计数、Kali 回读、live 结果、成本和逐轮排障只记录在
[`runtime-v3-closure-ledger.md`](../audit/runtime-v3-closure-ledger.md) 及其链接的阶段审计中。

Authority: [总体设计与验收规范](runtime-v3-authoritative-design.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`capability-result-test-matrix.md`](capability-result-test-matrix.md)、
[`frontend-experience-blueprint.md`](frontend-experience-blueprint.md)。

本文件同时是后续执行的路线图与监督台账。每个阶段/任务只有满足“交付物 + 自动测试 + 可审计证据 +
阶段门禁”后，才允许从 `TODO` 改为 `VERIFIED`；设计文档写完不等于实现完成。状态行只保持当前
结论，不追加日期化执行日志或“补记”。

## 当前阶段快照

| 阶段 | 当前状态 | 范围/下一门禁 | 证据入口 |
| --- | --- | --- | --- |
| R0 | VERIFIED | 总体设计、D-01–D-10 与跨文档边界已冻结 | closure ledger、R0 设计审计 |
| R1 | VERIFIED | H1.1–H6.2 均已实现并验证；核心 Harness 与离线门禁收口 | closure ledger、R1 audit/gate |
| R2 | VERIFIED | 项目数据、WorkSession、资源策略、项目读模型与结果归一化收口 | closure ledger、R2 audit |
| R3 | VERIFIED | 统一工作台、主入口与真实产品 API 消费收口 | closure ledger、R3 audit |
| R3.5 / R3.6 / R4.0–R4.2 | VERIFIED | 仓库边界、Knowledge 默认检索、模型网关与项目输入基础已收口 | closure ledger 对应阶段 |
| R4 / V4.1–V4.7 | VERIFIED | 资产、分析、报告、资源目录、设置和能力域扩展已收口 | closure ledger、各 V4 audit |
| R5.0 / G5.1–G5.3 | VERIFIED | 设计门、离线 golden/fault、holdout、安全边界、性能与压力 SLO 收口 | closure ledger、G5 audit |
| G5.4P / G5.4A / G5.4C / G5.5A | VERIFIED | 产品展示、本地授权 live、领域展示、架构与能力矩阵闭合 | closure ledger、G5 audit |
| G5.4B | VERIFIED（mock/contract + 操作员确认可选外部边界） | 外部平台/云/OSINT/MCP 为高级可选扩展；离线合同通过，真实外部 live 不冒充已验证 | g54b readiness audit、W4 release audit |
| G5.5B | VERIFIED | 发布冻结、manifest/SBOM、升级回滚与最终 Kali 回读完成 | release design、W4 release audit、closure ledger |
| V3.0.0 | VERIFIED（不可变基线） | 稳定运行时、产品面、部署与门禁已冻结 | `v3.0.0` 标签、v3.0.0 baseline audit |
| V3.1 产品化 | VERIFIED（v3.1.0 基线） | Diátaxis 文档、版本/构建元数据、贡献、安全与发布入口 | 产品文档、构建/分发、仓库治理、产品 UI 与发布门禁已收口；`v3.1.0` 为不可变基线 |
| V3.1.1 | VERIFIED（上一不可变基线） | Portable headless benchmark 基线、TSecBench 接入模板、用户报告保留与通用 Scope/环境边界 | `v3.1.1` 发布标签与 [headless benchmark audit](../audit/v3.1-headless-benchmark-baseline-audit.md) |
| V3.1.5 | VERIFIED（当前稳定版本） | V3.1.2–3.1.5 的挑战级编排、验证进展预算、证明图上下文、受控 A/B、预算/委派小修与分发收口 | `v3.1.5` 发布标签、[closure ledger](../audit/runtime-v3-closure-ledger.md) 与 TSecBench 接入/受控观测证据 |
| V3.2 任务求解架构 | IN PROGRESS（按离线阶段门禁持续建设；真实官方 A/B 集中推迟至 V3.2.5） | Planner–Dispatcher–Worker、Fact/Intent 图、确定性链、Tool RAG、预算与证明图升级 | [V3.2 蓝图](v3.2-task-solving-harness-blueprint.md)、[Task-Solving Harness 合同](../runtime-v3-contracts/31-task-solving-harness.md)、[蓝图评审审计](../audit/v3.2-blueprint-review.md) |

R4.0–R4.2 的提前页面接入与旧设置语义已退场；R4 主线保持 V4.1–V4.7 原编号。
R5 的本地扩展 live 证据不能替代真实外部 live；本次 G5.4B 仅在操作员明确接受真实外部
live 为可选边界、离线合同通过且缺配置保持 blocked/unverified 的范围内关闭，未执行项保持
`not_run`。

## V3.0 发布前收口波次（W0–W4）

以下波次是对现有 R5 收口工作的执行分解，并已纳入 V3.0.0 稳定基线；它们不是新增的 V3.1
功能路线。每波都使用同一 DoD、clean gate、Kali 同步和审计账本；在上一波退出条件满足前不开始
依赖它的后续工作。

| 波次 | 当前状态 | 任务范围 | 退出条件 |
| --- | --- | --- | --- |
| W0 | VERIFIED | 仓库生命周期规则、运行时生成物清理边界、文档归属与基线门禁 | `runtime` durable/generated 归属明确；清理工具只删除显式允许目录；仓库卫生与文档门禁通过 |
| W1 | VERIFIED | ToolRuntime/Capability Registry 与领域 pack 分离、原生命令工具协议进入 providers、能力包 entry-point SDK、环境 readiness、远端 Python/browser provider 合同、控制面模块边界 | Core wheel 可独立提供标准 ToolRuntime/Registry/模型工具协议；能力 pack 不反向依赖内部实现；插件合同稳定；环境状态统一；没有本机静默回退 |
| W2 | VERIFIED | 跨平台启动、`netsec init/doctor/env/serve/worker`、本地/SSH/Docker/Remote MCP workspace 接入 | 新机器可从干净克隆完成启动；本地、SSH VM、Docker 竞赛和 MCP 配置可回读；失败原因可操作 |
| W3 | VERIFIED | 四个 partial 能力域深度、真实工具链和远端 browser 后续能力面 | 每项新增能力具备真实 producer/normalizer/read-model/UI/测试；矩阵按证据更新，partial 有明确 owner 或关闭 |
| W4 | VERIFIED | 严格 unseen 边界、G5.4B 离线合同与可选外部接受、发布冻结、最终文档迁移与清理 | 所有内部缺口关闭；外部 live 按操作员边界记录为 not_run；最终设计与 wheel/部署包一致 |

W0/W1/W3/W4 的执行细节和证据由 `docs/how-to/maintain-repository.md`、能力矩阵、
`docs/audit/runtime-v3-closure-ledger.md`、`docs/audit/w3-domain-depth-live-audit.md` 与
`docs/audit/w4-release-freeze-audit.md` 维护。

## V3.1 产品化里程碑

详细设计见 [v3.1-productization-design.md](v3.1-productization-design.md)。V3.1 以兼容方式改进产品文档、
版本/构建元数据和仓库治理，不改变 V3.0 运行时合同。

| 任务 | 当前状态 | 范围 | 退出条件 |
| --- | --- | --- | --- |
| P1 Diátaxis 文档系统 | VERIFIED | 教程、操作指南、参考资料、原理解释四类入口；迁移旧指南与部署文档；根 README/贡献/安全/变更记录 | 四类索引与正文齐全、无孤页/死链/根层污染，文档布局门禁通过 |
| P2 版本与真实构建 | VERIFIED | `VERSION` 与 8 个分发包统一为 3.1.0；便携包读取同一版本；wheel/安装入口验证 | 8 个 3.1.0 wheel 与便携包构建成功；安装后的 `netsec --help/init/doctor` 可运行；分发边界与完整门禁通过 |
| P3 V3.1.0 发布候选收口 | VERIFIED | 最终产品化任务、clean-clone 使用验收、Kali 同步与完整发布门禁 | release/holdout、GitHub Actions、Kali 回读和构建/安装验证全部通过 |
| P4 创建 `v3.1.0` 发布标签 | VERIFIED | 发布负责人确认后的不可变 annotated tag 与标签门禁 | `main`、`release/v3` 与 `v3.1.0` 指向同一发布快照；完整门禁与远端构建回读通过 |
| P5 运行态稳态最终复验 | VERIFIED | UI 高密度列表分页、共享预算调度、托管靶场韧性、正式远端 Kali 与 watchdog | 完整 release/holdout、隔离分发安装、真实浏览器走查和远端回读全部通过 |

证据入口：`docs/audit/runtime-v3-closure-ledger.md` 的 V3.1 产品化条目及后续 V3.1 审计。

## 下一阶段：评测与能力迭代

详细边界与基线证据见
[Headless benchmark baseline audit](../audit/v3.1-headless-benchmark-baseline-audit.md)。

| 任务 | 当前状态 | 当前范围与退出条件 |
| --- | --- | --- |
| E1 Headless 打包与最小 benchmark | VERIFIED | portable bundle + Dockerfile、确定性与真实模型闭环、用户报告保留、本地精确 Evaluator |
| E2 TSecBench 托管接入 | VERIFIED（接入与受控运行；不宣称榜单优势） | 已具备单份 SP 的 CLI/控制面/Web 编译与启动入口、确定性 TSecBench brief 合同、typed VPN preflight、通用 request/hint 合同、目录读取、角色路由、靶场生命周期、提交与对账；真实 TSecBench 受控运行已接入，完整竞争力仍由后续版本优化验证 |
| E3 能力与性能专项优化 | PENDING | 依据真实 benchmark 的得分、预算、缓存、轮次、工具失败和延迟数据决定，不针对单一 benchmark 写 Kernel 特判 |

## V3.1.2–V3.1.5 版本迭代路线

| 版本 | 当前状态 | 范围与退出条件 |
| --- | --- | --- |
| V3.1.2 基础能力、题目建模与并行编排 | VERIFIED（离线，纳入 v3.1.5） | 修复已知产品/运行缺陷；把外部题目目录展开为隔离的挑战级会话，让专业 Role 真正参与并按共享预算并行运行；补齐结构化外部状态、清理与可复现回归，不引入概率调度或证明搜索算法 |
| V3.1.3 验证进展预算与可恢复性 | VERIFIED（离线，纳入 v3.1.5） | 在现有客观进展证据、共享预算和动态靶场边界上实现校准的进展/成本信号、预算续算与切题决策，以及部分可观测、不可逆副作用条件下的恢复/停止后重开策略；以离线故障注入和同模型 A/B 验收 |
| V3.1.4 证明图上下文与证明义务搜索 | VERIFIED（离线，纳入 v3.1.5） | 3.1.4-A 实现确定性证明图工作记忆、自然语言义务和 bounded 选择；3.1.4-B 实现模型提出的 AND-OR 证明义务搜索、分支隔离、可恢复性与预算约束 |
| V3.1.5 稳定收口与下一轮评测 | VERIFIED（稳定基线；v3.1.5） | 受控 A/B 工具、完整门禁、八 wheel 构建、隔离安装、便携包 smoke 与预算/委派小修已完成；真实 TSecBench 受控运行仅作基线观测，不宣称榜单优势 |

V3.1.3 的设计、失败模式、非目标和离线验收见
[可验证进展预算与远程靶场恢复设计](v3.1.3-verified-progress-and-target-recovery-design.md)。

| V3.1.3 当前切片 | 状态 | 退出范围 |
| --- | --- | --- |
| 可验证进展驱动的共享预算续算 | VERIFIED（离线） | 事件游标、官方结果/多 flag 进度强信号、内容指纹去重、活动证据与可花费进展分离、归一化成本、Beta 先验/UCB、按初始公平份额限额、期望收益门槛、Director 仅影响排序不放大预算、恢复状态和模型不可越权；claim/artifact/重复证据不再单独构成续算进展 |
| 研究级调度数据面与可替换策略接口 | VERIFIED（离线） | 输出策略无关的切片/任务特征与官方标签；固定预算、公平轮转、verified-progress、UCB、Thompson、Successive Halving 共用同一只读策略接口；离线计算 Brier/ECE、预算饥饿、错误放弃与 regret；缺失官方标签不记零，不把离线结果写成 live 收益 |
| 外部动态靶场生命周期与恢复 | VERIFIED（离线） | 声明式 status/start/stop、幂等/对账、单调代次、清理证明、root-only reset、重复失败健康信念与动作前平台 status 对账；远端停止/缺失/端点漂移先阻断原动作再 reset；Docker ephemeral reset 真正删除重建并由 Docker 分配地址，外部与 ephemeral 均接入 Headless Runner；真实托管 live 仍留给 3.1.5 |

V3.1.4 的设计、失败模式和非目标见
[证明图上下文与证明义务搜索设计](v3.1.4-proof-graph-context-and-obligation-search-design.md)。

| V3.1.4 当前切片 | 状态 | 退出范围 |
| --- | --- | --- |
| 3.1.4-A 证明图工作记忆与义务投影 | VERIFIED（离线） | durable 图投影、官方/证据/覆盖/清理义务、legacy 默认与 `proof_graph` 显式开启、自然语言 workboard、内部 ID 排除、依赖闭包支持的 Evidence/Observation 选择、无模型计划时平台派生义务前沿 |
| 3.1.4-B 证明义务树与验证前沿 | VERIFIED（离线） | 模型通过 `reflect.proof_plan` 提出有界 AND/OR 义务树；叶节点可按 `target` 绑定当前代次证据、accepted finding 与 cleanup，平台接受/拒绝不再只看全局布尔值；按可验证性、priority/focus、深度输出有界前沿；resume 从 Reflect action 重建；不宣称 MCTS、学习型策略或真实得分收益 |

V3.1.5 的收口、分发与受控 A/B 口径见
[稳定收口与 Benchmark A/B 设计](v3.1.5-stable-closure-and-benchmark-ablation-design.md)。

| V3.1.5 当前切片 | 状态 | 退出范围 |
| --- | --- | --- |
| 受控 Benchmark A/B 清单、执行与汇总工具 | VERIFIED（离线） | 白名单覆盖预算调度、Director、proof_graph 与固定并发；不复制 `.env*`/运行物，不改变模型/Scope/Evaluator/总预算；计划和摘要冻结版本/修订号/输入哈希，拒绝 dirty live；首异常即停并保留部分真相；汇总官方分数、成本、缓存、清理、调度和 proof 计数，并导出研究数据集与策略离线比较；缺失值不记 0 |
| 分发构建与隔离安装 smoke | VERIFIED（离线） | 八个 wheel 构建成功；全新 venv 安装全部 wheel 后 `netsec --help`、临时 home `init`、`doctor` 均通过且无必需未就绪项；便携包不含秘密/运行态/测试 |
| 授权 live Benchmark A/B | PLANNED | 同一模型、题目、总预算下运行脱敏基线/消融并冻结真实结果；未执行前不宣称榜单优势 |

V3.1.2 的当前设计、失败模式和进入 live 前的验收标准见
[基础能力、挑战建模与并行编排设计](v3.1.2-foundation-and-challenge-orchestration-design.md)。

| V3.1.2 当前切片 | 状态 | 退出范围 |
| --- | --- | --- |
| 挑战级目录展开、隔离会话与并行 Campaign | VERIFIED | 一题一 Session/Run、声明式专业 Role、共享预算、结果与清理边界 |
| 有界模型辅助 Role 路由 | VERIFIED | 不透明题号可按声明路由分类，越界/遗漏回退确定性规则且用量计入总预算 |
| 挑战内批量/续跑多 Agent 委派 | VERIFIED（离线） | 单次 `delegate` 支持多目标任务并走 `delegate_many` 并行入口；自动委派只在官方拒绝、连续失败或竞争性证明分支时触发，初始 12% 剩余额度，并记录新证据/成本/单位新证据成本；无有效贡献不继续自动拨款 |
| Provider 共享熔断与可恢复暂停 | VERIFIED（离线） | 结构化 401/402/403 立即失败；`retryable=false` 不在 Adapter/Kernel/客户端重试；正 `Retry-After` 交由 Campaign 熔断等待；half-open 单探测、同 Run 恢复、连续 outage 硬截止、Judge/Verifier 同路径、失败重试 usage 去重与缺失 usage 保守估算；离线故障注入通过 |
| 单份评测说明（SP）编译入口 | VERIFIED（离线） | CLI、控制面 API 与 Web 专业任务面共用编译器；严格字段抽取与验证，支持 query/JSON body、多 header、无外部靶场、typed preflight、可选 `benchmark.hint`、内联凭据扫描和 Provider pricing/headers/backend 保留；目标 scope 必须显式授权，不修改 Kernel/Judge 前端业务分支 |
| 官方提交回执、canonical Finding 与结果展示 | VERIFIED | 多 flag 进度、重复/拒绝语义、已验证结果、双语报告与前端展示链闭合 |
| 真实托管基线复测前校准 | PLANNED | 在明确授权的新 live 窗口中验证平台状态、并发、预算与结果对账；不得以离线门禁冒充 |

## V3.2 任务求解架构升级路线（IN PROGRESS）

详细设计见 [V3.2 任务求解 Harness 与自主能力升级蓝图](v3.2-task-solving-harness-blueprint.md)。
设计评审与启动前合同决策见 [V3.2 蓝图评审审计](../audit/v3.2-blueprint-review.md)。
本路线以 V3.1.5 为兼容基线，先建设可调度、可并行、可恢复的任务求解能力，再叠加证据/预算/
证明搜索算法；任何新路径都必须通过离线合同、回放、合成任务和故障注入门禁，不改变
V3.1.5 默认行为，不引入 benchmark 特判。最终能力结论必须使用同模型/同预算/同墙钟 A/B，
但该付费窗口只在 V3.2.5 组合系统完成全量离线收口与高置信度评审后显式授权运行；V3.2.1–
V3.2.4 不以未成熟中间形态反复跑官方评测。

| 阶段 | 当前状态 | 范围与退出条件 |
| --- | --- | --- |
| V3.2.0 任务求解合同与 Task Board | VERIFIED | Fact/Intent/Hint/Lease/WorkerTrace 合同、事件与持久化、投影与指标；合同、事务、恢复、租约 fencing、目标代次、事实信任、预算预留、兼容和 guard/holdout 门禁通过，默认路径保持兼容 |
| V3.2.1 Planner–Dispatcher–Worker + Trace Observatory | VERIFIED（ModelExchange/角色与 Campaign Director 采集、结构化工具与运行日志、只读 API、三页签 Frontend Trace Explorer、历史 Trace 挖掘、离线测试、browser 走查与远端回读均已收口；真实 A/B 仍推迟至 V3.2.5） | Planner loop、Dispatcher、单题内 N Worker、Intent-scoped Projection、暂停/steer/cancel；无重复租约、无预算越界、无工具调用失败/tool_crashed、终态无活跃租约与 artifact 读回闭环；模型/工具/日志请求响应可重建且付费或辅助模型调用采集失败时 fail closed；Trace 查询 API、三页签 Explorer、完整请求/返回 JSON、step 关联、preview-before-download、历史 Trace 挖掘与目标清理幂等回归通过 |
| V3.2.2 确定性链、Tool RAG 与重评估 | IN PROGRESS（设计权威已建立，按规则/ChainPerceptor、重评估与 UI、Tool RAG、录制与清室复测四个切片离线推进；不跑真实模型/官方靶场） | ChainPerceptor、unlocked/gap chains、VariantSweep、Reassessment/Stagnation、Tool RAG、RecordingProxy/CleanRoomRetester；规则不含 benchmark 特判 |
| V3.2.3 预算与自适应调度 | PLANNED | Intent 预算、PUCT/UCB/verified-progress、Planner/Worker 模型分工、成本上限与续算；离线调度模拟证明不越界、不饿死未开始任务，最终 live 对比留给 V3.2.5 |
| V3.2.4 证明图上下文与义务搜索 | PLANNED | 最小充分证据子图、AND/OR 义务树、分支隔离、可恢复性约束与可选搜索；分支/回滚/代次/预算离线测试及合成上下文 Token/cache 门禁通过，最终 live 对比留给 V3.2.5 |
| V3.2.5 同预算评测与稳定收口 | PLANNED | 完整门禁、8 wheel/便携包、同模型同预算同墙钟 A/B、TSecBench/Cybench 结果与发布；官方结果可回放，不宣称未验证优势 |

前端与产品投影是每个 V3.2 阶段的退出条件：V3.2.1 起必须交付 Task Solving 概览、Intent/Worker/
租约/阻塞/预算视图；后续阶段同步交付事实信任、链线索、证明图与 A-B 研究视图。前端只消费
additive read model，Task-solving 关闭时保持 V3.1.5 现有界面和兜底行为。
V3.2.1 进入 V3.2.2 前的
[运行时 Trace、模型交互与历史证据挖掘设计](v3.2.1-runtime-trace-observability-design.md)：
模型交互/工具/日志的可重建采集、Trace 查询 API、Run Analytics 内的 Trace Explorer，以及
只读历史 SQLite 挖掘与 issue cluster 回归已通过离线合同、browser fixture、clean commit 与
远端回读；当前切片已收口，可以进入 V3.2.2。该切片没有使用真实模型、付费官方靶场或
GitHub 推送。
V3.2.2 的规则所有权、派生引导、Tool RAG 冻结、重评估信号、录制/清室复测和分片退出条件见
[V3.2.2 确定性链、Tool RAG 与重评估设计](v3.2.2-deterministic-guidance-tool-rag-reassessment-design.md)；实现从 Slice A 开始，不把设计完成冒充阶段收口。
每个阶段的页面走查按 [前端全页面走查清单](../reference/frontend-walkthrough-checklist.md) 执行，
包含桌面/移动、中英文、状态/空/错误/长内容、Markdown/报告/Flag/证据渲染和历史踩坑回归。

## V3 最终稳定收口（S1–S7）

| 收口项 | 当前状态 | 当前退出范围 |
| --- | --- | --- |
| S1 发布治理与 CI | VERIFIED | 稳定发布分支、fast-forward 同步门与 Runtime V3 CI gate 固化；历史 tag 不移动 |
| S2 长期记忆产品闭环 | VERIFIED | 项目/会话/Run 单调收紧、项目记忆 API/审计/软删除、UI 管理入口与正向回归完成 |
| S3 远端 Kali workspace 透明同步 | VERIFIED | 活动 Run 增量镜像、冲突、删除基线、校验回读、失败事件与真实 Kali 验证完成 |
| S4 首次单页配置 | VERIFIED | 模型与环境真实 API 复用、完成标记、显式跳过、项目交接与设置后回访完成 |
| S5 严格未见 holdout | VERIFIED（工程收口；能力分数如实保留） | 冻结未见集、委派预算修复、暂停目标清理、真实成本/缓存/清理证据完整；不把已见集重跑冒充未见提升 |
| S6 Kali 存储与工具安装治理 | VERIFIED | 可再生成缓存清理、旧运行物归档移除、用户态真实工具统一目录、manifest/tool-inventory 可读；SageMath/gcloud 诚实保留 unavailable/unverified |
| S7 本地单管理员认证 | VERIFIED | 单 admin、Argon2、服务端 session、限速、审计与登录/改密 UI 完成；多用户/RBAC 退场；部署知识同步在认证态可一次性授权或明确延迟 |

S5 的严格未见流程已收口，但硬 CTF 自主解题分数仍应按真实结果保留；后续能力提升必须使用新的
未见样本，不能用已见题回放替代未见验证。七项的实现提交、门禁计数、live 成本、缓存与 Kali
清理回读见 [`v3-final-stabilization-audit.md`](../audit/v3-final-stabilization-audit.md)。

## 1. R0 收口结论

R0 整体设计已经形成闭环：

- 项目、WorkSession、Run、AgentInstance、Preset、Role、TargetContext、ContinuityMode、
  DeliveryContract 的职责明确；
- Run 是唯一执行/证据/终态单元；一个 Run 可以有多个 Preset×Role 的 AgentInstance；
- Agent Chat 从 `main` 组织，可创建/加入项目但必须确认授权；Professional Mode 基于已有项目，
  可指定 Preset、TargetContext、ContinuityMode、Role、DeliveryContract；
- 专业能力的常驻基础层、渐进披露/召回、四层记忆、上下文/缓存、Prompt/Description Registry、
  多 Agent 委派与竞赛/真实场景持久化已定义；
- 前端 Agent 对话、任务跟踪、AgentTree、ContextInspector、DecisionPanel、EvaluatorTrace、
  ProofChain、响应式/本地化与真实状态体验已定义；
- 能力结果、页面映射、测试层与当前能力差距已列入矩阵；
- D-01 至 D-10 设计决策已关闭（详见 `r0-design-decisions.md` 与
  `docs/audit/r0-design-audit-2026-12-18.md`）。

### 1.1 最终配置维度（不可混淆）

| 维度 | 值 | 说明 |
| --- | --- | --- |
| `preset` | `main / general / assessment / ctf / benchmark` | 起始工作/协调姿态；`assessment` 是广义评估/收集/探索，可覆盖资产、供应链、云资产、OSINT、审计和报告 |
| `target_context` | `lab / live / competition` | 目标场景；`live` 表示实网环境（真实授权业务/生产/云环境），不是持续时间 |
| `continuity_mode` | `single_run / sustained` | 单次执行/持续作业；`sustained` 通过 Sustained Operation + 可恢复 Run 实现 |
| `delivery_contract` | 报告/flag/官方 Evaluator/trace/repair 等 | 只从真实 Adapter/Outcome/Evaluator 目录选择 |
| `role` | 专业领域 Role | 19 个领域 Role 的目标目录；与 Preset、TargetContext、ContinuityMode 正交 |
| `environment` | Local VM/Container/Sandbox/MCP 等 | 执行环境，不等于 TargetContext |

目标环境与持续时间不再混入 Preset 枚举：使用 `live`（实网环境）与 `sustained`（持续作业）。
`competition` 不单列 Preset，由 `target_context=competition` + Preset + Adapter 组合。

## 2. 分阶段路线与任务划分

### 2.1 阶段编号、插入收口与退出规则

规范顺序为：
`R0 → R1 → R2 → R3 → R3.5 → R3.6 → R4.0 → R4.1 → R4.2 → V4.0 设计门（已确认）→ V4.1 DoR（已完成）→ R4 主体（V4.1–V4.7）→ R5（G5.1–G5.5）`。

- R3.5、R3.6、R4.0–R4.2 是宿主阶段的正式插入收口阶段，不是平行路线，也不替代原 R4
  主体任务 V4.1–V4.7；它们共享同一套 Kernel、Harness、工具运行时、证据链和验收体系。
- 任何插入阶段都必须具备权威设计、实现提交、受影响测试、clean 完整 release gate、Kali
  远端验证、涉及 UI 时的真实浏览器验收，以及 `runtime-v3-closure-ledger.md` 闭口记录，
  才允许从 `TODO` 改为 `VERIFIED`；设计文档或接口存在不算完成。
- R4.0–R4.2 已作为 R4 前置基础收口；R4 剩余正式任务直接回到 V4.1–V4.7 原编号，不再使用
  没有映射关系的 `R4.3+` 临时叫法。若后续确实出现跨任务阻塞需要单独立门，应先在本路线图
  登记一个具名 R4.x 插入阶段，写清范围、依赖、受影响的 V4.x 任务和退出证据，再开始实现。
- 插入阶段的收口证据同时登记在本路线图与 `docs/audit/runtime-v3-closure-ledger.md`；插入
  阶段不得绕过 R1–R4 原有退出条件、live acceptance 规则或防跑偏门禁。

| 阶段 | 定位 | 权威设计 | 闭口证据 | 状态 |
| --- | --- | --- | --- | --- |
| R3.5 | R3 后的仓库边界、依赖方向与 V2 物理退场 | `repository-architecture.md` | `runtime-v3-closure-ledger.md` R3.5 节；clean 代码形态验收 | VERIFIED |
| R3.6 | 领域解析服务化与 Knowledge 默认本地 BM25/SQL graph | `r3.6-web-intel-and-knowledge-retrieval.md` | `runtime-v3-closure-ledger.md` R3.6 节 | VERIFIED |
| R4.0 | R4 前置：统一模型网关、目录、思考强度与上下文/cache 基础 | `r4.0-model-and-project-input-foundation.md` §2 | `runtime-v3-closure-ledger.md` R4.0 节 | VERIFIED |
| R4.1 | R4 前置：项目材料、Run 冻结、工作区物化与 Git 能力包 | `r4.0-model-and-project-input-foundation.md` §3 | `runtime-v3-closure-ledger.md` R4.1 节 | VERIFIED |
| R4.2 | R4 前置：模型设置、项目材料面板、角色搜索与 Run provenance | `r4.0-model-and-project-input-foundation.md` §4 | `runtime-v3-closure-ledger.md` R4.2 节 | VERIFIED |
| V4.0 | R4 主体开工前的总体产品能力域、展示面、API/producer、图、配置、i18n 与阶段验收设计门 | `v4.0-r4-product-capability-experience-design.md`、`v4.1-assessment-plan-and-surface-foundation-design.md` | 设计已确认；`../audit/v4-perspective-capability-readiness.md` 与 V4.1 小设计卡已冻结 | VERIFIED（设计门） |

### R0 — 设计冻结（已完成）

| Task ID | 任务 | 产出/证据 | 状态 |
| --- | --- | --- | --- |
| R0-01 | 多 Agent/Project/WorkSession/Run/AgentInstance 产品蓝图 | `product-blueprint.md`、根方案 amendment | VERIFIED |
| R0-02 | Preset/TargetContext/ContinuityMode/Role、常驻工具、渐进披露、上下文、记忆、Prompt Registry、Sustained Operation、竞赛 headless | `agent-harness-blueprint.md` | VERIFIED |
| R0-03 | 能力结果与 T0–T5 测试矩阵 | `capability-result-test-matrix.md` | VERIFIED |
| R0-04 | 前端体验/AgentTree/ContextInspector/DecisionPanel/EvaluatorTrace/状态矩阵/响应式 | `frontend-experience-blueprint.md` | VERIFIED |
| R0-05 | D-01 至 D-10 决策记录、最终命名、跨文档审计与路线追踪 | `r0-design-decisions.md`、`r0-design-audit-2026-12-18.md`、本文件 | VERIFIED |

R0 退出条件：设计文档与 Runtime V3 contracts 无原则冲突；核心概念/页面/能力/测试有映射；
未开始业务实现；无 live run。R0 已在设计层关闭。

### R1 — Harness 核心与合同实现

目标：先实现真正的能力组织/上下文/记忆/委派/持续作业基础，不先改页面。

| Task ID | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- |
| H1.1 | Preset/TargetContext/ContinuityMode/Role/Skill/Tool/Prompt/Description Registry schema 与校验 | R0 | schema、版本/hash/兼容性单测、非法组合负例 | VERIFIED |
| H1.2 | 19 个领域 Role 覆盖矩阵、拆分/重命名 migration/alias、Role-Capability Coverage 测试 | H1.1 | Role 目录配置、coverage matrix、无孤立 pack 测试 | VERIFIED |
| H1.3 | 确定性 Prompt/Description composer（平台/Preset/Role/Skill/Tool/Adapter） | H1.1 | 组合顺序/哈希/冲突/缓存测试、无目标或 benchmark 特判 | VERIFIED |
| H2.1 | Root/Child AgentInstance、DelegationRequest/Result、Preset×Role×TargetContext×ContinuityMode 冻结解析 | H1.1 | provenance、结构化回执/证据引用/预算/取消/白名单测试 | VERIFIED |
| H2.2 | 并行只读、租约/心跳、同目标 mutation lock、幂等、审批、清理/readback、取消传播 | H2.1 | 并发/冲突/故障注入/恢复/无重复副作用测试 | VERIFIED |
| H2.3 | Sustained Operation + Durable Run：持久调度、event cursor/checkpoint、waiting（provider/evaluator/approval）、节点接管、自动续跑/暂停 | H2.1/H2.2 | `h-m3-sustained-operation-design.md`；重启/预留恢复/节点接管/waiting/resume/预算/取消/清理/不误判终态离线 golden trace | VERIFIED |
| H3.1 | 常驻基础工具注册/preflight、环境不可用/策略拒绝原因、open/full 授权语义、稳定 schema | H1.1 | `h-m3-base-tools-and-authorization-design.md`；base tool 合同、环境/策略/approval 测试、resident-first schema 稳定性测试 | VERIFIED |
| H3.2 | Capability/Skill 搜索-激活-粘性、Provider 预检、能力不可用原因、无固定 workflow | H3.1 | `h-m3-progressive-disclosure-design.md`；pack 显式/兼容激活、动态 Skill、未知 gap、preflight、缓存前缀稳定与无固定工具序列测试 | VERIFIED |
| H4.1 | AgentInstance ContextBuilder：稳定前缀、追加历史、动态尾部、artifact/evidence 指针、checkpoint 压缩 | H2.1/H3.1 | `h-m4-context-compaction-design.md`；前缀 hash、append-only、压缩/恢复、cache >=90% 回放测试 | VERIFIED |
| H4.2 | 四层 Memory、写入/召回/可信提升/过期删除、竞赛关闭跨 Run、跨项目隔离 | H2.1 | `h-m4-memory-isolation-design.md`；隔离/污染/提升/删除/恢复/secret 测试 | VERIFIED |
| H5.1 | Competition headless 自动读题-调度-提交-官方反馈闭环、结果 bundle、隔离/时限/重启 | H2,H3,H4, competition contracts | 多 Role 竞赛 golden trace、fake evaluator accepted/pending/rejected、隔离/恢复测试 | VERIFIED |
| H5.2 | `target_context=live` 评估/作业路径：RoE/审批/change/cleanup、single_run 与 sustained 组合 | H2,H3,H4 | live context policy、持续作业/审批/清理/恢复 golden trace | VERIFIED |
| H6.1 | Harness 指标：cache、context、active tools、delegation quality、memory isolation、recovery | H2–H5 | 指标采样、阈值/回归测试、报告 | VERIFIED |
| H6.2 | Golden trace/fault injection 汇总与 R1 门禁 | H1–H6.1 | 离线全套测试、无 live；所有未决失败登记 | VERIFIED |

模块详细设计：[`h-m1-configuration-registry-design.md`](h-m1-configuration-registry-design.md)、
[`h-m2-agent-instance-delegation-design.md`](h-m2-agent-instance-delegation-design.md)、
[`h-m3-base-tools-and-authorization-design.md`](h-m3-base-tools-and-authorization-design.md)、
[`h-m3-progressive-disclosure-design.md`](h-m3-progressive-disclosure-design.md)、
[`h-m4-context-compaction-design.md`](h-m4-context-compaction-design.md)、
[`h-m4-memory-isolation-design.md`](h-m4-memory-isolation-design.md)、
[`h-m5-competition-headless-design.md`](h-m5-competition-headless-design.md)、
[`h-m5-live-context-sustained-design.md`](h-m5-live-context-sustained-design.md)、
[`h-m6-harness-metrics-design.md`](h-m6-harness-metrics-design.md)、
[`h-m6-r1-golden-fault-gate.md`](h-m6-r1-golden-fault-gate.md)。
H1.1–H1.3 与 H2.1–H2.2 已按这些设计实现并通过定向与 Runtime V3 回归测试；
H2.3 已由最小协调器实现：Operation Store 只保存协调状态和租约，RunManager 负责
start/resume/pause/cancel，RunEvent/checkpoint 继续是执行与终态真相。`revision` 作为 fencing
epoch，同 owner 续租不变、接管递增；审批 pending 在 Kernel 中立即进入 `awaiting_approval`，
不会消费后续模型动作。离线覆盖预留后崩溃复用、provider/evaluator 退避恢复、durable approval
signal、预算/时间窗、取消传播、cleanup guard 和租约接管 fencing；未以 live run 替代回归门。

H3.1 已建立 resident base capability 清单与统一 preflight：基础工具无需 Pack 激活即进入统一
Capability 目录；环境 feature 缺失或 Provider/handler 不可用会进入模型可见 health/guidance，
但不会进入可调用 tool schema。Preset/Role allowlist 不能隐藏基础工具，显式 deny 在 ToolRuntime
执行边界返回 `POLICY_BLOCKED`；`authorization_mode=open` 只对授权 scope 内的 resident base tool
采用可审计 `platform_policy` 自动审批，scope、raw-execution trust、baseline/cleanup/readback 和
显式 deny 均保持硬边界。resident tools 在 native schema 中优先稳定排序，Pack 激活只在尾部增加
specialist tools；Python base tool 经配置的 ExecutionEnvironment 运行。

H3.2 已完成渐进披露：`capability.search` 支持显式 search（可 `activate=false`）、activate、
deactivate，兼容 query-only 激活首匹配；激活/停用依赖闭包与 observation 回放保持粘性，未知
query 返回 `unknown_capability_gap`，ToolRuntime 在结果与下一轮 Context 中附带 Provider
preflight。内部 `skill.search` 只返回轻量 metadata，未知查询带 closest 候选；激活返回 bounded
SkillManifest 并进入 `ModelVisibleContext.dynamic_skills`，只投影到 current-state 的
`additional_skills`，不改变 system/stable prefix/prompt bundle/history。Role 基线 Skill 不可被
目录 payload 删除，动态 Skill 不改变工具权限；恢复完全从 durable observations 重建。

H4.1 已完成每个 AgentInstance 的稳定上下文与 checkpoint 压缩：stable system/task/scope/
profile/role/tools prefix 在普通轮次不变，历史按原生 action/tool pair 追加；900K/1M profile
保持 316.8K/320K cache-safe 水位，压缩目标不超过水位的 25%，切点只落在 action 边界并保留
配对尾窗。压缩写入幂等 `context.compacted` 事件和同事务 checkpoint，摘要累积保存目标、
scope/outcome、artifact 指针、未决观察、mutation/cleanup、evaluator 和终态候选并统一脱敏；
SQLite 恢复对跨 run、generation、cutoff、尾部与 checkpoint 不匹配 fail-closed。provider-native
消息回放证明 stable prefix 不变、压缩后重新 append-only，稳态 cache 命中 >=90%；未以 live run
替代回归门。

H4.2 已完成四层 Memory 收口：AgentInstance working memory 默认实例私有；WorkSession 记录同项目
同会话的目标/决定/澄清；Project 只接受 Judge/Verifier/Platform 确认且有 evidence 的 confirmed
fact；Global Knowledge 保持默认不自动注入，只在显式 `include_global` 检索时跨项目只读参与。
候选写入带来源、scope、confidence、TTL 与脱敏摘要；evaluator/原始提交和 secret/flag 形态不进入
长期存储。SQLite 默认启用（Knowledge 仍关闭），Preset/Role 默认 `read_write`/8 条；竞赛/评测
默认禁用跨 Run 层且允许任务显式 `cross_run_memory` 开关，Project/WorkSession 严格按项目/会话
隔离。cancel/failed/partial/paused 不写跨 Run 成功记忆；成功收口只提升任务目标、操作员/平台
决定及 Judge-accepted verdict。删除/过期保留无敏感内容的 tombstone 并写 audit；旧 memory 表
重建迁移时清除 legacy 原始文本。Context 只投影 scope/source/trust/time/artifact refs，不暴露内部
ID，且不改变 stable prefix 与 cache hash。定向与全量离线门禁结果见 R285。

H5.1 已完成竞赛 headless 收口：竞赛 manifest 通过 Registry 解析 Preset/Role，并以
`target_context=competition`、`continuity_mode=single_run` 注入同一个 Runtime V3 Kernel；
headless 使用 session-local SQLite Memory，根与委派子 AgentInstance 共享 Run 事件流但保持实例
工作记忆与证据身份边界。ChallengeSession 新增可恢复 `paused` 状态，持久化 wall deadline 与
workspace seed；pending evaluator 不再伪装为终态 partial，重启恢复不重置时限、不覆盖已有工作区，
并在 DB 存在时以 `resume=true` 重新挂接同一 Run。竞赛终态/暂停均原子写出 typed
`competition_bundle.json`，记录官方 verdict、attempt trace、Preset/Role/AgentInstance provenance、
Run 指标与结果路径，不复制 secret、原始提交或完整 transcript。实现按职责拆为
`headless.py`、`headless_providers.py`、`challenge_process_runner.py`、`challenge_session.py`、
`competition.py` 与 `competition_bundle.py`，并新增机械规模门禁；验证结果见 R286。

H5.2 已完成 live context 收口：`TaskSpec.live_context_policy` 冻结每个 live Run 的状态、目标
allow/deny scope、允许 HTTP 方法、destructive ceiling、认证许可、时间窗、mutation/raw execution
模式、审批 TTL 与备注；未显式声明时采用只读、raw blocked、无认证、低 destructive ceiling 的保守
默认。ToolRuntime 在 baseline/审批/执行之前统一评估 policy status、时间窗、项目根域展开后的 scope、
bounded regex deny pattern、方法、score、认证与 raw execution；`approval_required` 即使环境为
`approval_policy=auto` 也必须等待 operator，`authorized` 仅由平台在 RoE 内记录
`platform_policy`。live 目标写操作仍强制 baseline→compensating rollback→同路径 readback，
子 AgentInstance 继承同一冻结 policy，Manager 拒绝以变更后的 policy 恢复既有 Run；产品入口从
Project RoE + `risk_mode` 确定性编译 policy。Context 在稳定前缀中投影无内部句柄的
`ModelVisibleLiveContext`。single_run 与 Sustained Operation 使用同一合同，持续作业的审批、
清理、暂停恢复和续 Run golden trace 均已闭合。设计见
`h-m5-live-context-sustained-design.md`；验证结果见 R287。

H6.1 已完成 Harness 指标与回归门收口：`RunViewModel.harness_metrics` 挂接
`HarnessMetricsReport`，统一从同一 Run 事件快照投影 model usage/cache、context、active tools、
delegation quality、memory isolation 与 recovery。AgentKernel 在模型调用时写入有界
`HarnessContextSample`（只含计数、代际与 hash，不含目标/memory 正文或内部句柄）；provider 未回报
cache 字段时明确标记 `cache_telemetry_reported=false`，报告以 `not_measured` 呈现而不伪造 0%。
稳态 cache ≥90%、稳定前缀零变化、memory scope 零越界、委派结果合同与恢复 pending-action 零重放
均成为 typed gate；报告 status 由 gates 推导，缺测为 `incomplete`、违规为 `failed`。原有
RunSummary token/cache/cost 字段改由同一投影填充，避免双重口径。实现按 usage/context/execution/
metrics 拆分为有机械上限的小模块，未增加任务分支、模型 DSL 或 live 调试；设计见
`h-m6-harness-metrics-design.md`；验证结果见 R288。

H6.2 已完成 R1 golden/fault 汇总与离线门收口：`tests/fixtures/runtime-v3/r1-gate.json` 将 H1.1–H6.2
映射到 required tests 与 16 个代表性 golden/fault 节点；`tests/gates/runtime_v3_r1_gate.py` 在 clean
commit 上执行清单、解析 JUnit 并要求每个 golden/fault 节点真实 passed（missing/failed/skipped 均失败）。
`runtime_v3_fast_gate.py` 的核心选择表已补齐 H2 concurrency/instances、H3 base/progressive、
H4 compaction/memory、H5 competition/live 与 H6 metrics/recovery，未再出现“测试存在但门未选”。
R1 关闭前的能力语义收口包括：同一 Run 的父子 Agent 共享 HTTP cookie jar、
Browser、Shell/process 会话，不同 Run 严格隔离；纯本地只读 `PYTHON_RUNTIME` 能力按执行语义并发，
共享会话、raw execution、远程/未知执行环境保持串行；正常 `model_finished` 子委派回执映射为
`completed`，预算耗尽/暂停/清理未决仍为 `partial`，证据仍是候选并由父/根 Judge 或 Verifier 决定
最终权威；补齐 `context_sample_coverage` 与 R1 required-test skip fail-closed。设计见
`h-m6-r1-golden-fault-gate.md`，执行证据只记录在 closure ledger。

R1 退出条件已满足并关闭：H1.1–H6.2 全部 `VERIFIED`；离线 golden trace、故障注入、恢复、
缓存/上下文/记忆/租约/清理与隔离门禁通过，且 R1 期间未启动 live run。后续 R2 才进入
产品数据基础与能力结果投影。

### R2 — 产品数据基础与能力结果投影

目标：把项目、会话、AgentInstance、资源策略、能力结果和项目聚合建立成稳定 API/存储。

| Task ID | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- |
| D2.1 | Project/Engagement/ScopeSnapshot 身份映射与兼容迁移设计/实现 | R1,H1.1 | API schema、迁移/回滚/历史 provenance 测试 | VERIFIED |
| D2.2 | WorkSession（Agent 对话/专业任务）与 Run root/AgentInstance 树持久化 | R1,H2.1 | 数据库/API/恢复/权限/项目归属测试 | VERIFIED |
| D2.3 | ProjectResourcePolicy（global -> project -> run 交集）与读写/审批接口 | H1.2,H3.1 | 越权拒绝、默认基础资源、readback/审计测试 | VERIFIED |
| D2.4 | 项目读模型：累计 Assets/Coverage、Findings、Reports/Dossier，重建与查询 | R1,H4.2 | rebuild、provenance、分页、空/未知状态测试 | VERIFIED |
| D2.5 | 代表性能力结果 schema/Normalizer：Recon/OSINT、Web/API、Crypto、Host/AD、CTF/Benchmark | capability matrix | T0–T2 schema/归一化/去重/脱敏测试 | VERIFIED |
| D2.6 | 控制面 API/versioning/contract tests 与无第二真相审计 | D2.1–D2.5 | API 契约、negative/permission、重建一致性测试 | VERIFIED |

R2 退出条件：数据模型与 API 可重复构建项目视图、资源策略严格收窄、能力结果有真实 producer；
无 UI 大改，不改 Kernel/Judge/Evaluator 终态语义。

R2 已完成并关闭（R292 重审收口）：Project 继续使用不可变 `ProjectConfigSnapshot` 版本管理
scope 与 `ProjectResourcePolicy`；WorkSession 以 `agent_chat` / `professional_task` 两类一等持久化，
编辑及未绑定会话首次绑定均追加版本并冻结 `config_snapshot_id`，Run 归属、run-link 索引与
AgentInstance 树可从 TaskSpec/事件流重建（启动/维护期自动 reconciliation）；资源策略在 production
ToolRuntime 硬执行 global installed → project enabled → environment allowed → run selected 收窄，
覆盖 pack registry/动态搜索、MCP、Skill、子 Agent 继承与持久化 Run 恢复校验；显式空集合不回退默认。
项目读模型按需重建累计 Assets/Coverage/已确认 Findings/Reports/Dossier，交付结果消费官方 Evaluator
feedback；CapabilityResult 归一化保留 provider/version/action/duration/environment/redacted target
provenance，并结构化 RSA/数论结果且不把秘密原文写入项目读模型。Sustained WorkSession Run 真正创建
Sustained Operation，非法请求在创建 Operation 前 fail-closed。实现按 models/base/schema/inventory/
resolver/operations/capability projection/normalizer/read-model/API 拆分并通过机械行数上限；
`/runtime-v3/projects`、`/work-sessions`、`/config-snapshots`、`/scope-roots`、`/resource-policy`、
`/tasks`、`/read-model`、`/assets`、`/coverage`、`/findings`、`/reports`、`/dossier`、
`/capability-results` 与 `/runs/{run_id}/agent-tree` 已接入权限与版本化契约。
验证结果与 R291 提前关闭纠正见 R292；后续 R3 工作台已按本节边界完成。

### R3 — 统一工作台与核心操作页

| Task ID | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- |
| U3.1 | 全局导航分组、固定当前项目 ContextBar、上下文列表列/路由迁移与旧兼容入口退场（不保留旧别名重定向） | R2 | 路由/导航/项目切换/桌面与窄屏浏览器测试 | VERIFIED |
| U3.2 | Agent 对话：自然语言、项目复用/创建授权确认、Run 卡、AgentTree、ContextInspector、DecisionPanel、专业模式交接 | R1/R2/U3.1 | 真实 API + 浏览器状态矩阵；授权确认前不起 Run；0 console error | VERIFIED |
| U3.3 | Professional Mode：已有项目 guard、Preset/TargetContext/ContinuityMode/Role/DeliveryContract、专业任务会话、EvaluatorTrace | R1/R2/U3.1 | 真实 API + 浏览器；项目/会话隔离；evaluator 状态真实 | VERIFIED |
| U3.4 | Project Management：项目列表/创建/编辑抽屉、基础可用资源画像、RoE/配额渐进披露、资源矩阵 | R2/U3.1 | 项目 CRUD/回读/权限/默认资源/窄屏测试 | VERIFIED |
| U3.5 | Project Tasks：项目内 Run 列表/详情/筛选、AgentTree、审批/暂停/恢复/取消、证据/报告入口 | R1/R2/U3.1 | 真实 API + 浏览器；各状态/错误/恢复验证 | VERIFIED |
| U3.6 | R3 视觉与可访问性验收：信息层级、渐进披露、zh/en、无障碍、390×844 无溢出 | U3.1–U3.5 | 浏览器截图/记录/状态矩阵；不靠接口返回替代 UI 验收 | VERIFIED |

R3 退出条件：页面只通过真实 API 读数据；所有空/加载/失败/权限/只读/部分状态可操作；所有主操作有
明确结果；Agent 对话与专业任务历史分离；项目创建不隐式启动 Run。

### R3.5 — 仓库架构、依赖边界与 V2 退场（插入收口阶段）

范围：按 `docs/design/repository-architecture.md` 收敛 V3 仓库分层与依赖方向，使 `agent/`
只承载 Runtime V3 Kernel/Harness，`services/` 只承载平台业务/外围服务；将 V2 runtime、
worker、workflow、旧路由、旧配置、历史 oracle 与旧门禁从当前 V3 分支物理退场；测试资产、
门禁工具和 fixture 归位到 `tests/`；保留 `skills/` 等外部能力语料。

退出条件：V3 生产路径不再依赖已退场 V2 模块；依赖边界与仓库结构有机械门禁；不存在
“冻结但仍在仓库里”的兼容副本；clean 门禁与收口台账证据齐全。状态：**VERIFIED**。

### R3.6 — Web Intelligence 边界与 Knowledge 默认检索（插入收口阶段）

范围：恢复 `services/web_intel/netsec_web_intel_service/` 的 V3 领域解析与结果归一化
服务边界；跨服务能力结果合同归入 `packages/contracts/`；Knowledge 默认使用本地 SQLite/
SQL BM25 + SQL metadata，并可启用 SQL graph 扩展；Hybrid 仅显式启用；设置页与部署
入口暴露真实检索策略和生效通道。

退出条件：默认 BM25 路径不依赖向量、重排或外部检索服务；失败通道可观察；设置页与
Kali 实际 API/浏览器验收通过；设计、测试与闭口台账齐全。状态：**VERIFIED**。

### R4 — 结果页面与能力域扩展

R4.0–R4.2 是 R4 的前置基础收口，已登记在 §2.1；R4 主体任务的正式编号仍为原路线中的
V4.1–V4.7：

R4 主体必须按 `Capability Ready → Presentation Ready` 双就绪门推进：领域/perspective 先有真实
handler/provider、结构化结果、normalizer、证据/覆盖与 T0–T3，再基于真实样本完成 T4 高工艺展示；
能力未就绪时只显示缺口/unavailable，不先造空壳页面。V4.0 设计门是这一顺序与展示合同的共同基线。
项目便捷使用与自动化由 control_plane 的 AssessmentPlan/WorkItem/AssessmentTemplate/TriggerRule 承担；
Kernel 不感知计划与定时器，触发器只通过标准 Run/WorkSession API 创建有界任务，不直接调用工具。
R4 采用本地单操作员、等价管理员的产品前提，不引入多用户/RBAC/项目成员共享；必须支持同一用户下
多项目并行、同项目多 WorkSession/多 Run 并行、后台继续、跨项目隔离、只读并行和同目标写 lease/lock。

#### R4.0–R4.2 — R4 前置基础（已收口）

| Task ID | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- |
| R4.0 | 统一模型网关/目录、思考强度、配置职责拆分、token/上下文/cache 基础 | R1/R3.6 | 模型目录/配置/factory/角色/压缩定向测试 + 完整 clean gate | VERIFIED |
| R4.1 | 项目文件/源码包/Git 材料、Run manifest 冻结、工作区物化、SSH SHA-256 staging、`workspace.git.*` | R2/R4.0 | 材料存储/归档/API、Run 冻结、provider/SSH、Git 能力测试 + Kali API/DB | VERIFIED |
| R4.2 | 模型设置、角色搜索/思考强度、项目材料面板、Run provenance、双语与布局 | R3/R4.0/R4.1 | 前端合同、typecheck/build/bundle-budget、隔离实例 Playwright/Edge 验收 | VERIFIED |

#### V4.0 — R4 主体总体设计门（已确认）

正式实现 V4.1 时，以已确认的
[`v4.0-r4-product-capability-experience-design.md`](v4.0-r4-product-capability-experience-design.md) 为基线。该设计把
R4 的能力域、页面与操作逻辑、项目级 read model/API/producer、资产关系图、缓存与缺测语义、
配置归属、国际化、状态矩阵、T0–T4 验收和 V4.1–V4.7 退出条件放在同一张监督表中。V4.0
不修改 Kernel、Judge/settlement 或命令解析；设计现已确认，V4.1 实现必须同时遵守 V4.0、
[`V4.1 模块小设计卡`](v4.1-assessment-plan-and-surface-foundation-design.md) 与
[`Perspective Capability Readiness 审计`](../audit/v4-perspective-capability-readiness.md)，
不得以“先看看页面”为由提前接入未就绪视角。当前状态：**V4.1–V4.7 均为 VERIFIED**。
各阶段实现、门禁、Kali 回读和浏览器矩阵证据只记录在 closure ledger 与阶段审计中。
V4.0 同时冻结主生态位：Agent 对话与专业模式保持两个主执行入口；AssessmentPlan、预置方案、
WorkItem、TriggerRule 是项目业务层支撑，不增加第三个执行模式或顶级入口。
实现原则同步冻结：模型拥有探索、假设、工具与委派选择；平台拥有 scope/权限/证据/coverage/Judge/
终态/恢复等确定性边界；Coverage Blueprint 是 rubric、Template/TriggerRule 禁止固定步骤序列，
任何按领域硬编码下一步工具的实现都按 workflow 回退处理。

#### V4.1 DoR 前置成果（已完成）

1. [`v4.1-assessment-plan-and-surface-foundation-design.md`](v4.1-assessment-plan-and-surface-foundation-design.md)
   已冻结 V4.1 的用户旅程、项目总览、quick-start、AssessmentPlan/WorkItem/AssessmentTemplate、
   模型结构化 `PlanProposal`、平台 `SuggestedAction`、`attack_surface` 视角、显式关系投影、API、
   本地单用户并发准入、状态矩阵、共享组件与 V4.2/V4.3 接口、五栏归属、T0–T4 和回退边界；
2. [`v4-perspective-capability-readiness.md`](../audit/v4-perspective-capability-readiness.md)
   已核实各视角的真实 producer 就绪状态、`output_kinds` 缺口与未覆盖能力 ID；历史基线只保留
   在该审计中，不在路线图复制易过期计数；
3. 门控结论：V4.1 只开启有真实 producer 的 `attack_surface` 基础表/覆盖/发现；关系图须等关系
   投影通过 T0–T2；云、供应链、Host/AD、源码保持 blocked，分别在 V4.6/V4.7 补能力。两份文档
   完成只代表 V4.1 可以进入实现，不代表 V4.1 已 `VERIFIED`。

#### R4 通用 DoR / DoD（所有 V4.x 任务适用）

每个 V4.1–V4.7 任务在编码前必须满足 `docs/design/v4.0-r4-product-capability-experience-design.md`
§11.1 的 Definition of Ready，至少包含：模块小设计卡、页面/用户旅程与状态矩阵、真实能力就绪
矩阵、数据/API/迁移/readback、五栏归属、并发与隔离矩阵、T0–T4 与真实浏览器验收计划，以及零未决
问题。没有通过 DoR 不开始编码。

每个任务在标记完成前必须满足同文档 §11.2 的 Definition of Done：真实 producer→normalizer→read
model→API→UI 链路、T0–T4 合同/负例/并发恢复测试、真实浏览器覆盖正常/空/错/未知/部分/等待/
窄屏/项目与会话切换/后台运行、clean 完整 release gate、Kali 同步与 build revision 核对、文档和
能力矩阵台账更新、无 workflow/领域分支回退、诚实报告未完成与未 live 的部分。缺少任一证据不得
标记 `VERIFIED`。

#### V4.1–V4.7 — R4 主体任务

| Task ID | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- |
| V4.1 | Assets & Assessment Surface：资产与测绘工作区、typed perspective registry、attack_surface 首个视角；AssessmentPlan/WorkItem/AssessmentTemplate 与项目总览 quick-start（手动/保存计划/建议式触发，不自动运行）；本地单用户多项目/多会话切换、草稿隔离与项目级并发准入基础；累计资产/覆盖/来源/provenance、真实关系图与默认表格 | D2.4/D2.5/U3.1/V4.0 | 规范化结果投影、perspective/plan/template/并发准入合同测试 + 浏览器空/错误/未知/无 producer/多项目与多会话切换/后台继续/一键启动/保存计划状态 | VERIFIED |
| V4.2 | Run Analytics & Process：真实 KPI/cache/cost/contract failure、异常卡、Timeline/AgentTree/ContextInspector/DecisionPanel、实时与恢复下钻；WorkItem 状态从 Run/Operation 派生、coverage 缺口下一步建议、有界只读触发/排队、后台多会话 Run 的 queued/blocked/lease/lock/幂等与公平配额 | R1/D2.4/U3.5/V4.1 | 真实 metrics/event/plan/并发状态 fixture + 浏览器；无 producer 显示未采集；触发去重/冷却/预算/审计；同目标写锁与跨项目隔离 | VERIFIED |
| V4.3 | Reports & Evidence：Project Dossier + Run Report 双视图、canonical ReportBlock 阅读器、ProofChain/EvidenceViewer/ResultPanel、交付/Evaluator、导出/来源 | D2.4 + runtime reports | report block/proof chain 来源测试、浏览器阅读/证据下钻/导出与项目报告边界 | VERIFIED |
| V4.4 | MCP、Skills、Knowledge 全局目录与项目启用矩阵；Provider/资源健康和项目启用状态作为 AssessmentPlan/WorkItem 可运行前提 | H1.2/D2.3/U3.4/V4.1 | 健康/schema/版本/使用/project binding/plan prerequisite 测试与项目启用矩阵浏览器状态 | VERIFIED |
| V4.5 | System Settings 清理与真实 readback 验收；并发/预算/触发器/通知配额的全局限额与审计；不做多用户/RBAC 设置 | R2/U3.1/V4.2 | 全局设置/健康/凭据脱敏/并发/触发限额消费者测试与真实 API/浏览器回读 | VERIFIED |
| V4.6 | 能力域扩展 Wave A：Recon/OSINT、Web/API、Crypto、Host/AD、CTF/Benchmark 结果 schema 和 holdout | D2.5 + capability matrix | 能力域真实 handler、preflight、结果归一化、跨 Run 项目投影与双语展示门 | VERIFIED |
| V4.7 | 能力域扩展 Wave B：Whitebox/Vuln/Repair、Supply Chain、Reverse/Pwn、Forensics、Cloud/Adversarial、Exploitation/E2E、Misc | V4.6 + capability matrix | 云/供应链结果 producer、源码/SARIF/OSV/二进制/取证/遥测 normalizer、通用视角投影与保留 partial 边界的验收门 | VERIFIED |

R4 退出条件：每个页面元素都能映射到 producer/read model/API/test；项目报告不重新判定 Finding；
所有能力域在矩阵中有真实状态与下一缺口；UI 图表均有可读表格/数值；本地单用户多项目/多会话
并发、后台继续、跨项目隔离、只读并行与写 lease/lock 都有 API/浏览器/门禁证据。

#### R4 验证与证据

V4.1–V4.7 的实现提交、clean gate、Kali 回读、浏览器矩阵和后续补口均只记录在
`docs/audit/runtime-v3-closure-ledger.md` 与各 V4 阶段审计文件。路线图只保留阶段状态，
不再复制日期化审计摘要、提交号或测试计数。

### R5 — 跨领域成熟与发布基线

R5 是最后一个大阶段，必须先通过 **R5.0 最终成熟化、专业展示与发布基线总体设计门**，
再启动原 G5.1–G5.5。设计门文档为
`docs/design/r5.0-final-maturation-and-release-design.md`；它冻结最终完成定义、领域深度/
展示面、T5 live 策略、重型工具与 VM 空间策略以及本机/Kali 临时产物清理制度。
没有 R5.0 的 DoR 与最终无遗留标准，不允许直接开始 live 或发布冻结。

#### R5.0 前置设计门

| Task ID | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- |
| R5.0 | 最终 DoD、G5 子阶段拆分、领域/前端最终展示蓝图、T5 live 策略、VM 资源与临时产物清理基线 | R1–R4 | `r5.0-final-maturation-and-release-design.md`、cleanup 脚本/测试、资源基线、路线与台账更新 | VERIFIED（设计门） |

#### R5 执行子阶段与验收门

原任务映射：G5.1→G5.1A/B；G5.2→G5.2A/B；G5.3→G5.3A/B；G5.4→G5.4P/A/B/C；
G5.5→G5.5A/B。每个子阶段进入实现前仍须先完成对应模块级小设计卡，完成后按 R5.0
Definition of Done 提交测试、Kali 回读、真实浏览器（如涉及 UI）与阶段审计。

| Task ID | 上游任务 | 任务 | 依赖 | 必须提交的证据 | 状态 |
| --- | --- | --- | --- | --- | --- |
| G5.1A | G5.1 | 跨领域 offline golden traces 与故障注入：多 Agent Web/Recon/OSINT、Crypto/RE/Web 竞赛、live assessment、持续作业 | R5.0/R1–R4 | 可 replay trace、预算/取消/恢复/清理/终态结果、失败注入与真实 ToolRuntime 多 Agent 路径门 | VERIFIED |
| G5.1B | G5.1 | 领域 holdout 与 Agent path 回归：真实 handler/provider、normalizer、Role/Skill、fixture/holdout | G5.1A | 全 14 域 / 19 Role 覆盖矩阵、逐域 `known_boundary`、全节点无 skip 与能力输出归一化门 | VERIFIED |
| G5.2A | G5.2 | 安全/隔离/记忆/秘密/资源边界审计与负例 | R5.0/R1–R4 | 六组边界全景、scope/hash/SQL/秘密轮换与资源策略的正负例门 | VERIFIED |
| G5.2B | G5.2 | 并发/写锁/lease/幂等/cleanup/readback 负例与跨 VM staging 审计 | G5.2A | per-target 读写门、恢复 cleanup 证明重验、provider 生命周期净化与跨 VM archive 边界门 | VERIFIED |
| G5.3A | G5.3 | 性能、缓存、上下文水位、工具延迟、成本测量基线与回归对比 | G5.1A/R1/R4 | 真实 Kernel/ToolRuntime/compaction workload、上下文水位、0.25 retained target、工具延迟、缺测语义与 measured baseline | VERIFIED |
| G5.3B | G5.3 | 持续作业、多项目/多会话压力、重启接管与 SLO ratchet | G5.3A | RunManager/coordinator/admission/SQLite 压力、后台续跑、取消隔离、长历史恢复、retention 与只紧不松 ratchet | VERIFIED |
| G5.4P | G5.4 | 产品展示、操作面与真实 API 联调：浅色 Shell、状态组件、项目命令条、资产/关系/分析/报告、资源/知识/技能/设置 | G5.3B | 真实 API + 浏览器中英文、1440/390、空/错/部分/未知状态矩阵；无假数据、无溢出、无 console/网络失败 | VERIFIED |
| G5.4A | G5.4 | 本地授权 lab 真实模型 live acceptance（DeepSeek Flash） | G5.1–G5.3 / G5.4P | 只读主路径、暂停恢复、真实可逆变更与 cleanup/readback、Sustained Operation 预算和清理证明 | VERIFIED |
| G5.4B | G5.4 | 官方平台/云/OSINT 外部 live acceptance 与 Adapter 就绪 | G5.4A | 外部授权、官方 Adapter/Evaluator、账户/凭据和真实外部响应；任何 fixture/模型自述都不算通过 | VERIFIED（mock/contract；真实外部 live 按操作员接受为可选项） |
| G5.4C | G5.4 | 领域深度与最终展示面收口：专业 result/inspector/view、双语/窄屏/空错状态 | G5.4A/G5.1B | 逐域 typed result 到项目 read model、能力结果页、关系/覆盖下钻与完整浏览器状态矩阵 | VERIFIED |
| G5.5A | G5.5 | 能力矩阵、架构边界、扩展规范与无遗留审计 | G5.4C/G5.2B/G5.3B | 能力/结果 output 同源、逐域 owner 与边界、无未归属项、声明式扩展演练、源码边界审计 | VERIFIED |
| G5.5B | G5.5 | 发布冻结、打包、升级/回滚、SBOM、运维与清理交付 | G5.4B/G5.5A | clean gate、manifest/SBOM、Kali 回读、部署/回滚文档、最终干净提交 | VERIFIED |

R5 退出条件：G5.1A–G5.5B 全部通过并满足 R5.0 §3.8 的“无遗留”关闭条件；离线门禁全部通过后
才允许 live acceptance；capability floor/recall 不退化；所有结果和页面可从同一 Runtime V3
证据链解释；新领域扩展不触碰 Kernel/Judge/Evaluator/页面业务分支；本机/Kali 临时产物已清理、
重型工具安装有 VM 空间依据、最终部署与远端提交一致。

## 3. 决策到任务的追踪

| 决策 | 对应任务 | 关键验收 |
| --- | --- | --- |
| D-01 正交 Preset/TargetContext/ContinuityMode；competition 不单列 | H1.1/H1.2/H2.1/U3.3 | 非法组合拒绝；live/sustained 语义不回退为 Preset |
| D-02 子 Agent 可选 Preset、白名单/预算 | H2.1/H2.2 | 越权 delegate 拒绝；parent/child provenance |
| D-03 并行只读、写操作锁/幂等/清理 | H2.2/H6.2 | 并发/冲突/取消/readback 测试 |
| D-04 全局模型 + 派遣 reasoning effort/额度 | H1.1/H2.1/H6.1 | 冻结模型与额度、无 provider 泄漏 |
| D-05 四层记忆、证据提升、竞赛关闭 | H4.2/H6.1 | 跨项目隔离、不可信内容不提升、删除/过期 |
| D-06 headless 官方提交预授权 | H5.1/U3.3 | Evaluator accepted/pending/rejected 闭环、官方权威 |
| D-07 常驻基础工具/open 模式策略语义 | H3.1/H3.2 | 工具可见/不可用原因、硬边界不可绕过 |
| D-08 基础支撑能力 + 无用户 Prompt 编辑 | H1.3/R2/U3.4/U3.3 | 新项目开箱可用、外部资源显式确认、Prompt Registry |
| D-09 `sustained` Sustained Operation + Durable Run | H2.3/H5.1/H5.2/G5.1 | 重启/节点接管/waiting/resume/自动续跑/无无限 Run |
| D-10 19 Role 目录 + coverage matrix | H1.2/V4.6/V4.7 | 无孤立 capability pack、无无角色方法指导域 |

## 4. 监督与防跑偏门禁

1. 每个 Task 开工前必须有模块详细设计（输入、输出、状态、API/producer 映射、失败/回退、测试）。
2. 状态变更必须有 `commit + tests + evidence`；不允许仅改文档/接口存在就标记 `VERIFIED`。
3. 任何新增需要修改 Kernel、命令/参数解析、Judge/Evaluator 权威、终态结算或前端业务分支的领域/靶场，
   立即停止并回到能力/Preset/Role/Adapter/Skill/Provider 扩展路径。
4. R0/R1 期间不启动 live run；R2 可以用 fixture/replay；R3 只用真实本地 API/浏览器；R5 live 只在
   离线门禁通过后。
5. 每个阶段完成后做阶段审计并在本文件更新状态；任何设计修改必须同步改 `r0-design-decisions.md`/
   相关设计文档并补回归测试，不允许只在实现里偷偷改。
6. 最终报告必须列出：通过的测试/门禁、未通过的已知项、能力矩阵变化、缓存/上下文/成本指标、
   是否满足“新增领域不改核心”的扩展证明。

## 5. R0 最终确认

R0 设计包已完成整体自审：产品实体/页面、Harness 多 Agent/工具/上下文/记忆/持续作业、竞赛/
Benchmark、能力结果与测试矩阵、前端体验和 D-01 至 D-10 均已闭环。剩余内容属于**模块级详细设计**
和实现验证，不属于 R0 架构未决项；每个模块进入实现前仍必须按本路线补详细设计。
