# Current Audit Documents

状态：**历史验收证据索引**。本目录是提交号、门禁计数、Kali 回读、live 证据与失败修复的唯一可追加归属；
当前有效设计不在这里维护。全部活动文档从本页可导航。

## 发布基线、收口与方法

- [Runtime V3 closure ledger](runtime-v3-closure-ledger.md) — 阶段收口总账与证据指针；
- [Phase 3 acceptance](phase-3-acceptance.md) — Phase 3 历史验收记录；
- [Production readiness audit](v3-production-readiness-audit.md) — 生产就绪 blocker 与关闭证据；
- [V3 final stabilization audit](v3-final-stabilization-audit.md) — 发布治理、记忆、远端 workspace、holdout、存储与单管理员认证收口；
- [v3.0.0 release baseline audit](v3.0.0-release-baseline-audit.md) — 不可变 `v3.0.0` 发布锚点与已知边界；
- [v3.1 productization baseline audit](v3.1-productization-baseline-audit.md) — V3.1 文档、版本、构建、CI 与 Kali 回读；
- [V3.1 browser and durable headless audit](v3.1-browser-and-durable-headless-audit.md) — 真实浏览器全链路、durable competition headless 与证据脱敏分层修复；
- [V3.1 headless budget and agent scheduling audit](v3.1-headless-budget-and-agent-scheduling-audit.md) — 预算账本、公平切片、模型 director、分发构建与许可证边界；
- [V3.1 managed Cybench product audit](v3.1-managed-cybench-product-audit.md) — 产品托管 Cybench、显式能力包、一次性目标代次续跑与真实浏览器走查；
- [V3.1 runtime readiness closure audit](v3.1-runtime-readiness-closure-audit.md) — UI 高密度分页、共享预算调度、托管靶场韧性、正式远端 Kali 与 watchdog 最终收口；
- [V3.1 headless benchmark baseline audit](v3.1-headless-benchmark-baseline-audit.md) — portable 评测打包、最小 benchmark 真实模型闭环、报告保留与 TSecBench 接入边界；
- [V3.1 TSecBench live budget audit](v3.1-tsecbench-live-budget-audit.md) — 首次真实 TSecBench 运行、预算续跑与恢复缺陷修复；
- [Agent algorithm capability audit](agent-algorithm-capability-audit.md) — 10 题真实运行、预算调度、proof_graph/proof_plan、委派、动态靶场和 A/B 工具与先进算法目标的差距；
- [V3.1 runtime closure gap remediation audit](v3.1-runtime-closure-gap-remediation-audit.md) — 远端正式 Kali 治理与 12 项设计/实现缺口整改、验证与剩余 live 边界；
- [V3.1 TSecBench readiness audit](v3.1-tsecbench-readiness-audit.md) — TSecBench SP 编译、hint/preflight、控制面凭据传递与正式 Kali 目录准备；
- [V3.2 blueprint review](v3.2-blueprint-review.md) — V3.2 任务求解 Harness 蓝图的架构评审、风险修正与启动前合同决策；
- [V3.1 collection management and headless publication audit](v3.1-collection-management-and-headless-publication-audit.md) — 项目/会话搜索、排序、审计保留删除与 headless 产品面同步；
- [CI storage and budget extension audit](ci-storage-budget-extension-audit.md) — 干净检出 CI、预算补充、首次配置与分页收口；
- [W4 release freeze audit](w4-release-freeze-audit.md) — 发布冻结、打包、SBOM 与最终回读；
- [W4 entry readiness audit](w4-entry-readiness-audit.md) — W4 进入条件与遗留检查。

## 产品、设计与 V4 实现

- [R0 design audit](r0-design-audit-2026-12-18.md) — R0 总体设计包审计；
- [Product blueprint audit](product-blueprint-audit-2026-12-18.md) — 产品实体、页面与能力结果蓝图审计；
- [R4 baseline gap audit](r4-baseline-gap-audit-2026-12-20.md) — R4 基线对账与后续缺口；
- [V4 perspective capability readiness](v4-perspective-capability-readiness.md) — V4 视角与能力就绪度；
- [V4.1 implementation audit](v4.1-implementation-audit-2026-12-15.md) — 评估计划与攻击面基础；
- [V4.1–V4.4 closure recheck](v4.1-v4.4-closure-recheck-2026-12-21.md) — 前四项独立复核；
- [V4.2 implementation audit](v4.2-implementation-audit-2026-12-20.md) — Run 分析与过程指标；
- [V4.3 implementation audit](v4.3-implementation-audit-2026-12-20.md) — 报告与证据阅读；
- [V4.4 implementation audit](v4.4-implementation-audit-2026-12-21.md) — 统一资源目录；
- [V4.5 implementation audit](v4.5-implementation-audit-2026-12-21.md) — 系统设置与全局策略；
- [V4.6 implementation audit](v4.6-implementation-audit-2026-12-21.md) — Wave A 能力域；
- [V4.7 implementation audit](v4.7-implementation-audit-2026-12-22.md) — Wave B 能力域。

## 能力、安全、工具与仓库治理

- [Adapterless environment CLI onboarding audit](adapterless-environment-cli-onboarding-audit.md) — 无专用适配器的环境与外部 CLI；
- [G5.1A golden trace audit](g51a-golden-trace-audit.md) — 跨领域 golden replay；
- [G5.1B domain holdout audit](g51b-domain-holdout-audit.md) — 领域 holdout 与 Agent 路径；
- [G5.2A security boundary audit](g52a-security-boundary-audit.md) — Scope、审批、秘密与材料隔离；
- [G5.2B concurrency and staging audit](g52b-concurrency-staging-audit.md) — 并发、lease 与 staging 边界；
- [G5.3A performance and cache audit](g53a-performance-cache-context-cost-audit.md) — 性能、缓存、上下文与成本；
- [G5.3B sustained pressure audit](g53b-sustained-pressure-slo-ratchet-audit.md) — 持续压力、恢复与 SLO ratchet；
- [G5.5A capability architecture audit](g55a-capability-architecture-closure-audit.md) — 能力矩阵与架构闭环；
- [Operator environment tool registry audit](operator-environment-tool-registry-audit.md) — 执行环境与工具注册；
- [Operator tool projection and depth audit](operator-tool-projection-and-depth-audit.md) — 工具投影与领域深度；
- [Runtime V3 dependency boundary audit](runtime-v3-dependency-boundary-audit.md) — 核心、能力包与外围服务依赖边界；
- [Runtime V3 input material resilience audit](runtime-v3-input-material-resilience-audit.md) — 项目材料与输入韧性；
- [Steady-state task onboarding audit](steady-state-task-onboarding-audit.md) — 稳态任务接入；
- [Tool credential truth and settings flow audit](tool-credential-truth-and-settings-flow-audit.md) — 工具凭据与设置操作流；
- [W3 domain depth live audit](w3-domain-depth-live-audit.md) — W3 真实工具链、producer 与清理证据。

## Live、外部边界与 Benchmark

- [G5.4A core capability live sweep](g54a-core-capability-live-sweep-audit.md) — 本地授权核心能力 live；
- [G5.4A domain capability live sweep](g54a-domain-capability-live-sweep-audit.md) — 领域能力 live；
- [G5.4A live provider auth blocker](g54a-live-provider-auth-blocker.md) — 外部 live 凭据阻塞记录；
- [G5.4A local lab live acceptance](g54a-local-lab-live-acceptance-audit.md) — 本地授权靶场验收；
- [G5.4A precondition recheck](g54a-precondition-recheck-2026-12-23.md) — live 前置条件复核；
- [G5.4B external live readiness](g54b-external-live-readiness-audit.md) — 外部平台/云/OSINT/MCP 边界；
- [G5.4C domain presentation closure](g54c-domain-presentation-closure-audit.md) — 领域结果展示闭环；
- [R5 Agent Harness benchmark remediation Phase A](r5-agent-harness-benchmark-remediation-phase-a-audit.md) — Phase A 收口；
- [R5 Agent Harness benchmark remediation Phase B](r5-agent-harness-benchmark-remediation-phase-b-audit.md) — Phase B 收口；
- [R5 Agent Harness benchmark remediation Phase C](r5-agent-harness-benchmark-remediation-phase-c-audit.md) — Phase C 收口；
- [R5 Cybench unseen holdout preflight](r5-cybench-unseen-holdout-preflight-audit.md) — 严格未见集预检；
- [R5 expanded domain live validation](r5-expanded-domain-live-validation-audit.md) — 扩展领域 live 验证；
- [R5 G5.1/G5.2 recheck](r5-g51-g52-recheck-2026-12-22.md) — ToolRuntime、scope、secret 与 resume 复核；
- [R5 local benchmark sustained pilot](r5-local-benchmark-sustained-pilot-audit.md) — 本地 benchmark 与持续运行试验。

## 资料边界

V2 审计、旧 run 清单和失败日志保留在 Git 历史或本机忽略的 `ref/docs-archive/v2/audit/`，不作为 V3
当前设计或发布证据入口。
