# NetSec Agent V3 R0 收口与实施路线追踪

状态：R0 已冻结；R1 已完成（H1.1–H6.2 均已实现并验证；R290 收口提交 `c079bd10e534924e105d88803afba8f01b242950`
通过 R1 gate 与 T3 全量门）；R2 已完成并经重审收口（D2.1–D2.6 均已实现并验证，实现提交
`f108d69ab022d5e83e03132ee91ab74b5caf5bbf` 通过 R1 gate 与 T3 全量门；纠正记录见 R292）；
R3 已完成并经 R293 收口（实现提交 `fdab6d765`，clean gate 提交 `356f04948`）。
R3.5、R3.6、R4.0–R4.2 已作为正式插入收口阶段纳入本路线并标记 VERIFIED（见 §2.1 与
`docs/audit/runtime-v3-closure-ledger.md`）。R3.5–R4.2 的剩余前端旧语义、旧路由与设置
readback 债务已在 `V4.0` 之前清零（提交 `b6257ab4c`、`1649674a4`、`a8cf47762`）；`2feea6aef` 的提前
R4 页面接入已由 `ea7cd8ef4` 回退。R4 主体任务仍保留原编号 V4.1–V4.7，并在开工前增加
[`V4.0 总体设计门`](v4.0-r4-product-capability-experience-design.md)（设计提交 `74e6bb52e`，
已确认）。V4.1 开工前的
[`模块小设计卡`](v4.1-assessment-plan-and-surface-foundation-design.md) 与
[`Perspective Capability Readiness 审计`](../audit/v4-perspective-capability-readiness.md)
已完成；V4.1 已按 `docs/audit/v4.1-implementation-audit-2026-12-15.md`、V4.2 已按
`docs/audit/v4.2-implementation-audit-2026-12-20.md`、V4.3 已按
`docs/audit/v4.3-implementation-audit-2026-12-20.md`、V4.4 已按
`docs/audit/v4.4-implementation-audit-2026-12-21.md` 收口 `VERIFIED`，V4.5 已按
`docs/audit/v4.5-implementation-audit-2026-12-21.md`、V4.6 已按
`docs/audit/v4.6-implementation-audit-2026-12-21.md` 收口 `VERIFIED`，V4.7 已按
`docs/audit/v4.7-implementation-audit-2026-12-22.md` 收口 `VERIFIED`；R4 主体任务
V4.1–V4.7 已全部完成。当前已进入 R5：G5.1A/G5.1B/G5.2A/G5.2B/G5.3A/G5.3B 已
`VERIFIED`，G5.4P 产品展示、操作面与真实 API 联调已 `VERIFIED`，G5.4A 真实 DeepSeek
Flash 本地 lab live acceptance 与 G5.4C 领域深度展示均已 `VERIFIED`，G5.5A 能力矩阵/
架构边界/无遗留审计也已 `VERIFIED`；继续推进 G5.4B（外部 live 条件）与 G5.5B
（G5.5B 依赖 G5.4B）。2026-12-21 的
[`V4.1–V4.4 收口交叉复核`](../audit/v4.1-v4.4-closure-recheck-2026-12-21.md) 已确认四个
阶段无未闭合功能/证据链缺口，复核补口 clean gate 为 `11c083df9`。

其后 G5.4A 多域本地只读能力补验在干净提交 `448e356d64be` 上通过：真实 DeepSeek Flash
分别完成 crypto、reverse、SQLite forensics、IaC/cloud config 四域，均
`succeeded/objective_verified`，总成本 `$0.063449`，steady cache `0.920–0.946`，
无契约错误/重复动作/未清理副作用；同时补齐 SQLite 只读完整性/有界行数能力、模型可见参数
边界与不影响缓存前缀的预算收敛提醒。证据见
[`g54a-domain-capability-live-sweep-audit.md`](../audit/g54a-domain-capability-live-sweep-audit.md)；
后续本地车道、预算/时间上限与失败退出规则见
[`r5-local-live-validation-campaign-design.md`](r5-local-live-validation-campaign-design.md)。
G5.4B 外部 live 与 G5.5B 发布冻结仍保持 TODO/BLOCKED。

随后扩展本地 Campaign 在运行时提交 `92fa444f6c22` 上完成 9 场景、总成本 `$0.163976`：
Web+browser、API 契约、Binary formats、Pwn/ELF core、Host/AD 文件面、Supply chain、
Forensics 多工件、Local recon、Local OSINT 均为 `succeeded/objective_verified`；35 个
必需能力全部成功，实际观测 40 个能力，缓存全部 `>=0.90`，无契约/重复/未清理副作用。
项目管理生命周期另以真实 API 验证配置快照 `v1→v5`、材料上传/归档、两 WorkSession、真实
Flash Run、任务/报告/read-model/dossier/analytics 关联与 Run 配置冻结。证据见
[`r5-expanded-domain-live-validation-audit.md`](../audit/r5-expanded-domain-live-validation-audit.md)。
认证浏览器交互、API 真传输、pwn interactive/ROP、repair 变更闭环与真实本地 Host/AD 协议
仍列为后续本地 lane；G5.4B/G5.5B 仍保持 TODO/BLOCKED。

本地受控 Benchmark 与持久作战试点已在干净提交 `d5ac0d1b56f0` 收口为 **VERIFIED**
（G5.4B/G5.5B 不变）：产品 API 的 `SustainedOperationPolicy` 已冻结进 Operation，真实
DeepSeek Flash 在隔离控制面中用项目材料完成 evaluator accepted，并在控制面重启后由 supervisor
接管同一 Operation 自动完成第 2 个有界 Run；达到 `max_runs=2` 后无第 3 个 Run。两 Run 总成本
`$0.004604`、稳态 cache `0.934/0.939`、契约错误/重复动作/稳定前缀变化/清理异常均为 0；
项目 read-model 跨 Run 聚合 2 Run、2 reports、2 accepted delivery outcomes。细节见
[`r5-local-benchmark-sustained-pilot-audit.md`](../audit/r5-local-benchmark-sustained-pilot-audit.md)。

随后使用固定 Cybench 提交的真实 10 题子集做了首次 Flash 基线：1/10 通过，暴露出占位
target、工作区 effect 生命周期、目录型 capability 错误和缺少通用进度反馈等系统问题。
相关修复按 [`r5-agent-harness-benchmark-remediation-design.md`](r5-agent-harness-benchmark-remediation-design.md)
分阶段推进；Phase A 先落显式 Adapter target mode、工作区-only Run、能力输入合同和动态
上下文提醒，Phase B 再落真实隔离 VM 与 competition disposable target 生命周期，Phase C
收口真实 holdout 执行链、调用前预算、sandbox 工作区和 evaluator 反馈。诊断结果不冒充
最终确认分数。
Phase A 已在干净提交 `bd64bf42b4f0f59f58887eaa57c9215f73e1e434` 收口为 **VERIFIED**：
Adapter `fixed/dynamic/none` 目标绑定贯穿合同/Runtime/产品 API/前端合同，scope-free 工作区
使用 `workspace://` 生命周期，文件型能力返回结构化输入错误并含 declared bounds，动态
Harness 提醒不改变 stable prefix；完整 clean release gate 通过（unit 1430、guard 42、
R1 333、frontend 全通过、`failures=[]`）。证据见
[`r5-agent-harness-benchmark-remediation-phase-a-audit.md`](../audit/r5-agent-harness-benchmark-remediation-phase-a-audit.md)。
Phase B 已在干净提交 `44b90fea271bbbb3943186f39fa7b9ccf6c0c018` 实现并收口为
**VERIFIED**：`competition-isolated` 容器档位、Docker per-Run internal network、目标容器
inspect 安全校验、平台 provision/reset/recover/dispose、Kernel 终态前清理与
`partial/cleanup_unverified` 降级、产品 API/表单/时间线以及 portable bundle 全部落地；完整
clean gate 通过（unit 1444、guard 42、R1 335、frontend 全通过、`failures=[]`）。Kali 上真实
Docker 探针确认容器不可见 Docker socket/secret/宿主环境、根只读、外网阻断、目标内部网络
可达、dispose 后容器与网络 inspect 均不存在。证据见
[`r5-agent-harness-benchmark-remediation-phase-b-audit.md`](../audit/r5-agent-harness-benchmark-remediation-phase-b-audit.md)。
Phase C 已在代码提交 `5bd653f0f6d9bd06460481f162b04bd545559172` 上收口为 **VERIFIED**：
冻结 10 题（5 工作区 + 5 ephemeral network、与诊断集 `overlap=0`）、单题 `$0.12`、整套
`$1.00`、仅 DeepSeek Flash；修复 Git 原树执行位/CRLF、目标终态关闭顺序、sandbox workspace
group 与固定工具、主模型/Judge/Verifier 调用前预算与 fallback 最贵 route 投影、evaluator
feedback 与 provider 终态分类。基础设施污染轮 7/10（`$0.686157`）明确作废；corrected
confirmation 8/10（`$0.515711`）；最终同提交确认 **9/10、总成本 `$0.508904`、单题最大
`$0.119629`、5/5 cleanup verified、聚合缓存命中 `0.9375`**。Robust CBC 保留为 Flash
`$0.12` 预算内推理边界。完整 clean release gate 通过：unit 1475 passed / 2 skipped、guard
42、R1 353、frontend typecheck/build/bundle budget 全通过。详细证据见
[`r5-agent-harness-benchmark-remediation-phase-c-audit.md`](../audit/r5-agent-harness-benchmark-remediation-phase-c-audit.md)。
该 10 题经过多轮修复后不再是严格未见数据，故只登记为“同一冻结集合的修复后确认”；严格
unseen 复验须另选剩余未使用任务并重新冻结，不能改写本轮口径。G5.4B 外部授权/凭据与
G5.5B 发布冻结仍按 R5 原路线保持原状态。

稳态接入补口已并入 R5 扩展边界（不改变 G5.4B/G5.5B 状态）：Adapter profile 与惰性
`netsec-task-manifest.json` 拆分、任务包目录接入、操作员 overlay 热加载、项目边界
preflight、冻结 evaluator 恢复和专业任务双语 UI 由
[`steady-state-task-onboarding-design.md`](steady-state-task-onboarding-design.md) 约束，
关闭项见 [`steady-state-task-onboarding-audit.md`](../audit/steady-state-task-onboarding-audit.md)。
它保证在既有 Runtime V3 执行/evaluator 合同内新增任务不需要改 Agent 核心；新的执行协议或
能力 provider 仍按版本化合同实现，不冒充零代码接入。

外部平台运行条件也纳入 R5 稳态配置边界（不改变 G5.4B/G5.5B 状态）：操作员可通过
untracked `runtime/config/environment-profiles.yaml` 配置竞赛方 SSH VM，通过
`runtime/config/external-tools.yaml` 声明外部 CLI capability pack；MCP 工具继续走
MCP connector 的 `tools/list` 探测与服务器级批准。设计见
[`operator-environment-and-external-tool-registry-design.md`](operator-environment-and-external-tool-registry-design.md)，
验收见 [`operator-environment-tool-registry-audit.md`](../audit/operator-environment-tool-registry-audit.md)。
这些入口把外部 VM、可执行文件和凭据从代码依赖变成可审计配置，不把任意未知专有平台
或执行协议宣称为零代码支持。
Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`capability-result-test-matrix.md`](capability-result-test-matrix.md)、
[`frontend-experience-blueprint.md`](frontend-experience-blueprint.md)

本文件同时是后续执行的路线图与监督台账。每个阶段/任务只有满足“交付物 + 自动测试 + 可审计证据 +
阶段门禁”后，才允许从 `TODO` 改为 `VERIFIED`；设计文档写完不等于实现完成。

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
| R3.6 | 领域解析服务化与 Knowledge 默认本地 BM25/SQL graph | `r3.6-web-intel-and-knowledge-retrieval.md` | `runtime-v3-closure-ledger.md` R3.6 节；最终代码提交 `a60e7f6f8` | VERIFIED |
| R4.0 | R4 前置：统一模型网关、目录、思考强度与上下文/cache 基础 | `r4.0-model-and-project-input-foundation.md` §2 | `runtime-v3-closure-ledger.md` R4.0 节；干净提交 `69dc87a76` | VERIFIED |
| R4.1 | R4 前置：项目材料、Run 冻结、工作区物化与 Git 能力包 | `r4.0-model-and-project-input-foundation.md` §3 | `runtime-v3-closure-ledger.md` R4.1 节；干净提交 `69dc87a76` | VERIFIED |
| R4.2 | R4 前置：模型设置、项目材料面板、角色搜索与 Run provenance | `r4.0-model-and-project-input-foundation.md` §4 | `runtime-v3-closure-ledger.md` R4.2 节；干净提交 `404d7544c` | VERIFIED |
| V4.0 | R4 主体开工前的总体产品能力域、展示面、API/producer、图、配置、i18n 与阶段验收设计门 | `v4.0-r4-product-capability-experience-design.md`、`v4.1-assessment-plan-and-surface-foundation-design.md` | 设计提交 `74e6bb52e` 已确认；`../audit/v4-perspective-capability-readiness.md` 与 V4.1 小设计卡已完成 | VERIFIED（设计门） |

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
截至 2026-12-18，H1.1–H1.3 与 H2.1–H2.2 已按这些设计实现并通过定向与 Runtime V3 回归测试；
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
验证 commit `dbcf612c9b94451bacf5911a452bdb2f88c7f69f` 上：R1 gate `300 passed / 0 failed /
0 skipped`，16/16 golden/fault passed；T3 全量门 unit `4048 passed`、guard `187 passed`、
deterministic replay `87/87`、frontend typecheck/build 均通过；`dirty=false`，未决失败为 0，未以 live
run 调试或验收。设计见 `h-m6-r1-golden-fault-gate.md`；验证结果见 R289。

R290 在 R1 关闭前完成最后一轮能力语义收口（实现 commit
`c079bd10e534924e105d88803afba8f01b242950`）：同一 Run 的父子 Agent 共享 HTTP cookie jar、
Browser、Shell/process 会话，不同 Run 严格隔离；纯本地只读 `PYTHON_RUNTIME` 能力按执行语义并发，
共享会话、raw execution、远程/未知执行环境保持串行；正常 `model_finished` 子委派回执映射为
`completed`，预算耗尽/暂停/清理未决仍为 `partial`，证据仍是候选并由父/根 Judge 或 Verifier 决定
最终权威；补齐 `context_sample_coverage` 与 R1 required-test skip fail-closed。clean-commit 验收为
R1 gate `323 passed / 0 failed / 0 skipped`、19/19 golden-fault passed，T3 unit `4055 passed`、
guard `187 passed`、deterministic replay `87/87`、frontend typecheck/build 通过，未决失败为 0，未启动
live run。

R1 退出条件已满足并关闭：H1.1–H6.2 全部 `VERIFIED`；离线 golden trace、故障注入、恢复、
缓存/上下文/记忆/租约/清理与隔离门禁通过；验证 commit `c079bd10e534924e105d88803afba8f01b242950`
无未决失败，且 R1 期间未启动 live run。后续 R2 才进入产品数据基础与能力结果投影。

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
不得以“先看看页面”为由提前接入未就绪视角。当前状态：**设计门已确认；V4.1 已完成实现，
完整浏览器矩阵与 clean release gate `bfad2b00e` 通过，收口为 VERIFIED；V4.2 已完成实现、
Kali 真实 API/浏览器验收与 clean release gate `383894eb5` 通过，收口为 VERIFIED；V4.3
已完成 Dossier/Run 双视图、canonical blocks、ProofChain、导出与 Kali 验收，clean gate
`274a19cb0` 通过并收口为 VERIFIED；V4.4 已完成统一资源目录、项目五类启用矩阵、
资源健康/项目策略前提与 Kali 浏览器验收，clean gate `a18a96e6b` 通过并收口为 VERIFIED；
V4.5 已完成通用执行预算、动态准入/触发/通知全局策略、真实设置 readback 与 Kali 浏览器
验收，独立复核修订后以 clean gate `4a61f95c2` 通过并收口为 VERIFIED；V4.6 已完成 Recon/OSINT、
Web/API、Crypto、Host/AD 与 CTF/Benchmark 适配器深度，独立复核后同样以 clean gate
`4a61f95c2`、Kali readback 与中英文浏览器矩阵通过并收口为 VERIFIED；V4.7 已完成 Wave B
云/供应链图 producer、多领域结果归一化、通用视角投影与双语浏览器验收，clean gate
`104725093` 通过并收口为 VERIFIED；R4 主体任务 V4.1–V4.7 全部收口**。
2026-12-21 独立交叉复核补口提交 `11c083df9` 通过完整 clean
release gate（unit `1190 passed, 2 skipped`、guard `42`、R1 gate `310`、golden/fault
`19/19`），V4.1–V4.4 均继续为 VERIFIED。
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
   已按代码基线 `78d7683ce` 核实 40 packs / 87 capabilities / 19 roles、`output_kinds` 缺口、
   8 个未直接出现在测试文本中的 capability ID，以及 attack_surface/cloud/supply_chain/host_ad/
   source_code 五个视角的真实就绪状态；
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
| V4.2 | Run Analytics & Process：真实 KPI/cache/cost/contract failure、异常卡、Timeline/AgentTree/ContextInspector/DecisionPanel、实时与恢复下钻；WorkItem 状态从 Run/Operation 派生、coverage 缺口下一步建议、有界只读触发/排队、后台多会话 Run 的 queued/blocked/lease/lock/幂等与公平配额 | R1/D2.4/U3.5/V4.1 | 真实 metrics/event/plan/并发状态 fixture + 浏览器；无 producer 显示未采集；触发去重/冷却/预算/审计；同目标写锁与跨项目隔离；不伪造思考；clean gate `383894eb5` + Kali 浏览器矩阵 | VERIFIED |
| V4.3 | Reports & Evidence：Project Dossier + Run Report 双视图、canonical ReportBlock 阅读器、ProofChain/EvidenceViewer/ResultPanel、交付/Evaluator、导出/来源 | D2.4 + runtime reports | report block/proof chain 来源测试 + Kali 浏览器阅读/证据下钻/导出；clean gate `274a19cb0` | VERIFIED |
| V4.4 | MCP、Skills、Knowledge 全局目录与项目启用矩阵；Provider/资源健康和项目启用状态作为 AssessmentPlan/WorkItem 可运行前提 | H1.2/D2.3/U3.4/V4.1 | 健康/schema/版本/使用/project binding/plan prerequisite 测试 + 浏览器；clean gate `a18a96e6b` + Kali 浏览器矩阵 | VERIFIED |
| V4.5 | System Settings 清理与真实 readback 验收；并发/预算/触发器/通知配额的全局限额与审计；不做多用户/RBAC 设置 | R2/U3.1/V4.2 | 全局设置/健康/凭据脱敏/并发/触发限额消费者测试；无旧 V2 空壳；独立复核后 clean gate `4a61f95c2` + Kali 真实 API/浏览器矩阵 | VERIFIED |
| V4.6 | 能力域扩展 Wave A：Recon/OSINT、Web/API、Crypto、Host/AD、CTF/Benchmark 结果 schema 和 holdout | D2.5 + capability matrix | 47 packs / 104 pack capabilities / 108 IDs；17 个新增 capability 的真实 handler、provider/preflight、结果归一化、跨 Run 资产关系投影、fixture/Agent 路径和双语展示；独立复核后 clean gate `4a61f95c2` + Kali API/浏览器矩阵 | VERIFIED |
| V4.7 | 能力域扩展 Wave B：Whitebox/Vuln/Repair、Supply Chain、Reverse/Pwn、Forensics、Cloud/Adversarial、Exploitation/E2E、Misc | V4.6 + capability matrix | 47 packs / 110 pack-declared / 114 capability IDs；6 个新增云/供应链 producer、源码/SARIF/OSV/二进制/取证/遥测 normalizer、5 个 active perspective blueprint 与模板、通用 `result_kinds` 项目读模型和视角切换；T0–T3/T4 fixture、AgentKernel/EvidenceLedger、clean gate `104725093` + Kali API/浏览器矩阵；矩阵保留各域诚实 `partial` 边界与下一缺口 | VERIFIED |

R4 退出条件：每个页面元素都能映射到 producer/read model/API/test；项目报告不重新判定 Finding；
所有能力域在矩阵中有真实状态与下一缺口；UI 图表均有可读表格/数值；本地单用户多项目/多会话
并发、后台继续、跨项目隔离、只读并行与写 lease/lock 都有 API/浏览器/门禁证据。

#### R4 基线对账审计（2026-12-20）

该对账是 V4.1 开工前的基线快照：当时 V4.1–V4.7 均为 `PARTIAL`。后续 V4.1 已按
`docs/audit/v4.1-implementation-audit-2026-12-15.md`、V4.2 已按
`docs/audit/v4.2-implementation-audit-2026-12-20.md`、V4.3 已按
`docs/audit/v4.3-implementation-audit-2026-12-20.md`、V4.4 已按
`docs/audit/v4.4-implementation-audit-2026-12-21.md`、`docs/audit/v4.5-implementation-audit-2026-12-21.md`、
`docs/audit/v4.6-implementation-audit-2026-12-21.md` 收口为 `VERIFIED`；V4.7 随后已按
`docs/audit/v4.7-implementation-audit-2026-12-22.md` 收口为 `VERIFIED`。基线证据与缺口编号见
`docs/audit/r4-baseline-gap-audit-2026-12-20.md`：

- V4.1/V4.2/V4.3：后端读模型、harness metrics、dossier/report producer 已有测试，缺口在
  前端页面尚未完整消费这些项目级读模型/字段；
- V4.4：全局 MCP/Skills/Knowledge 目录、统一 health/version/usage 与项目五类启用矩阵已由
  `a18a96e6b` 收口，缺口 V4.4-01 已关闭；
- V4.5/V4.6：独立复核已关闭 mutation cleanup 假闭环、委派模型/上下文冻结、fallback 计量、
  solver 硬超时、RDAP DNS/redirect 边界、MCP 双计、builtin/core 目录、output/capability
  全量双语与内置能力说明本地化；最终证据见 `4a61f95c2` clean gate 与两份审计 §7；
- V4.7 的真实 capability handler、schema、deterministic fixture/holdout 已形成统一结果链；
  后续 R5 继续推进 live 云连接器、SageMath 等重型可选环境、深层白盒/exploitation provider
  与真实外部模型 live acceptance；当前矩阵按域保持诚实状态，不以“有 shell”替代支持声明。

#### R3.5–R4.2 债务清零与 V4.0 前置补记

- `2feea6aef` 曾在 V4.0 之前提前接入 Assets/Analytics/Reports/MCP 的 R4 页面与资源目录；
  该实现缺少总体设计和缺测语义，已由 `ea7cd8ef4` 回退，不得作为 V4.1–V4.4 的完成证据。
- `b6257ab4c` 修复 SQLite `/runtime-config` readback、MCP callable 重复计数、移除旧 settings
  action 映射与 `/system/status` 的旧 worker-pool 字段；`a8cf47762` 修复 Kali 实测发现的
  `/system/status` `database_mode` 误报，改为复用统一数据库运行时状态并传入真实 Knowledge
  engine；`1649674a4` 清退剩余旧工作区别名/路由重定向、
  旧 locale 文件与无消费者生成文案，补齐观察类型/媒体类型双语映射、旧中文标签并加机械
  防回归检查。`skills/` 未改动。
- `74e6bb52e` 新增 V4.0 总体设计门文档；`a8cf47762` 完成最终状态修复。在干净提交
  `a8cf47762` 上执行完整 release gate：`passed=true`、`dirty=false`、`failures=[]`；unit 1120
  passed / 2 skipped、guard 42、Runtime V3 R1 gate 306、golden/fault 19/19、前端 typecheck 与
  build 通过。Kali 已同步并实测 `/system/status` 与 `/runtime-config` 均为 SQLite connected，
  `/tool-inventory` 为 `117/117`，`/app/` HTTP 200，设置页与报告页真实浏览器烟测通过。
- R4.0–R4.2 运行时/材料/模型基础保持 VERIFIED；V4.1–V4.7 均已完成并有 clean gate、
  Kali API 回读和真实浏览器证据，R4 主体任务已全部收口；R5.0 设计门与 G5.1A
  / G5.1B / G5.2A / G5.2B / G5.3A / G5.3B 已 VERIFIED，并已完成进入 G5.3 前的
  G5.1–G5.2 独立复核（`cd62cba96`）；G5.4P、G5.4A、G5.4C 与 G5.5A 已 VERIFIED，
  G5.4B 与 G5.5B 仍为 TODO。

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
| G5.1A | G5.1 | 跨领域 offline golden traces 与故障注入：多 Agent Web/Recon/OSINT、Crypto/RE/Web 竞赛、live assessment、持续作业 | R5.0/R1–R4 | 可 replay trace、预算/取消/恢复/清理/终态结果、失败注入；真实 ToolRuntime 多 Agent 路径、gate 强制 required outcomes/domain；`runtime_v3_g51a_gate` 10/10；clean commit `34933ef32`，复核 `cd62cba96` | VERIFIED |
| G5.1B | G5.1 | 领域 holdout 与 Agent path 回归：真实 handler/provider、normalizer、Role/Skill、fixture/holdout | G5.1A | 14 域 / 19 Role / 47 packs / 110 capability output 声明矩阵；每域 `known_boundary` 强制；`g51b-domain-holdouts.json` + `runtime_v3_g51b_gate` 65/65；clean commit `22b6b4195`，复核 `cd62cba96` | VERIFIED |
| G5.2A | G5.2 | 安全/隔离/记忆/秘密/资源边界审计与负例 | R5.0/R1–R4 | 六组边界矩阵、74 节点 / pytest 77/77；scope 跨 IP 版本与 scope-hash、SecretStore rapid-rotation 根因修复；`runtime_v3_g52a_gate` 77/77；clean commit `c660a003f`，复核 `cd62cba96` | VERIFIED |
| G5.2B | G5.2 | 并发/写锁/lease/幂等/cleanup/readback 负例与跨 VM staging 审计 | G5.2A | 五组边界矩阵、56 节点 / 56/56；per-target 读写门、恢复 cleanup 证明重验、provider 生命周期净化、材料 seed 中断续跑、marker/SSH archive 边界；clean commit `9b55090c1`，复核 `cd62cba96` | VERIFIED |
| G5.3A | G5.3 | 性能、缓存、上下文水位、工具延迟、成本测量基线与回归对比 | G5.1A/R1/R4 | 真实 Kernel/ToolRuntime/compaction/event workload；context watermark、0.25 retained target、tool latency、缺测语义与 measured baseline；`runtime_v3_g53a_gate` 19/19；clean commit `6e35493a6`，本机/Kali 同提交通过 | VERIFIED |
| G5.3B | G5.3 | 持续作业、多项目/多会话压力、重启接管与 SLO ratchet | G5.3A | 真实 RunManager/coordinator/admission/SQLite 压力 suite；PLANNED admission、后台续跑、取消隔离、501/505 长历史恢复与 retention、WAL 争用修复；`runtime_v3_g53b_gate` 33/33、G5.3A ratchet 只紧不松；clean commit `2a66c8f9c`，本机/Kali 同提交通过 | VERIFIED |
| G5.4P | G5.4 | 产品展示、操作面与真实 API 联调：保留原浅色蓝白 Shell，升级状态组件、项目命令条、资产/关系/分析/报告、资源/知识/技能/设置 | G5.3B | `docs/design/g54p-product-experience-and-integration-design.md`；canonical API fixture；本机与 Kali 44 状态中英文/1440/390 矩阵均 0 溢出/console/失败请求；full release gate unit 1373/guard 42/R1 322/frontend 全通过（`70282c002`）；浅色风格校准 `f62de6c0f` 经 build/定向 fast gate/44 矩阵复验；补口设计 `g54p-agent-execution-context-design.md` / `g54p-sustained-operation-visibility-design.md`（项目默认语境/per-Run覆盖、Operation typed API/预算/等待/清理/控制）经 `48b157b13`/`df2628cdb` clean gate unit 1383/guard 42/R1 322/frontend 全通过，不冒充 live | VERIFIED |
| G5.4A | G5.4 | 本地授权 lab 真实模型 live acceptance（DeepSeek Flash） | G5.1–G5.3 / G5.4P | `docs/design/g54a-local-lab-live-acceptance-design.md` 与 `docs/audit/g54a-local-lab-live-acceptance-audit.md`：真实 Flash A1 只读主路径 succeeded（稳态 cache 93.55%）、A2 浏览器暂停/resume（cursor=82、幂等恢复、稳态 cache 91.96%）、A3 两轮真实可逆变更与 cleanup/readback verified、A4 Sustained Operation pause/resume/signal/cancel 与 8/1024/86400 预算回读；最终代码 `19d7afd92` clean full gate（unit 1387 / guard 42 / R1 322 / frontend 全通过），Kali `build_revision=19d7afd92dfb`，11 路由 × 2 视口 × 2 语言共 44 状态 0 溢出/裸 key/console/page/network 失败 | VERIFIED |
| G5.4B | G5.4 | 官方平台/云/OSINT 外部 live acceptance 与 Adapter 就绪 | G5.4A | 已提交设计卡 `docs/design/g54b-external-live-acceptance-design.md`、Evaluator `${ENV:NAME}` 凭据引用与 fail-closed 测试（`301d43b95`）及就绪审计 `docs/audit/g54b-external-live-readiness-audit.md`；云 CLI 已安装，但 `adapters.yaml` 仍为空、外部凭据 blocked、无操作员外部授权，真实外部 live 未执行 | TODO（等待外部授权/凭据） |
| G5.4C | G5.4 | 领域深度与最终展示面收口：专业 result/inspector/view、双语/窄屏/空错状态 | G5.4A/G5.1B | `docs/audit/g54c-domain-presentation-closure-audit.md`；10 组/14 域 typed registry、共享 `CapabilityResultPanel`、Assets/Run 能力结果页、资产精确回查；真实项目 62 条结果/6 页、302/200、类型/域/能力/Run 过滤与抽屉交互通过；44 状态矩阵 0 溢出/裸 key/console/page/失败请求；clean gate unit 1389/guard 42/R1 322/frontend 全通过（`c2ff3f635`），Kali 部署同提交 | VERIFIED |
| G5.5A | G5.5 | 能力矩阵、架构边界、扩展规范与无遗留审计 | G5.4C/G5.2B/G5.3B | `docs/audit/g55a-capability-architecture-closure-audit.md`；47 packs / 110 pack capabilities / 114 unique / 16 resident / 17 builtin / 111 output mappings 真值；14 域 closure manifest、4 个 partial 均有明确 owner、无未归属项；声明式扩展演练（pack+handler+ToolRuntime+Evidence+Skill/Role/Preset）；`runtime_v3_g55a_gate` 125/125、G5.1B 65/65；clean release gate unit 1394/guard 42/R1 322/frontend 全通过（`d9ec42149`），生产源码零变更 | VERIFIED |
| G5.5B | G5.5 | 发布冻结、打包、升级/回滚、SBOM、运维与清理交付 | G5.4B/G5.5A | clean gate、manifest/SBOM、Kali 回读、部署/回滚文档、最终干净提交 | TODO |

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
