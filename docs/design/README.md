# Current Design Documents

状态：**当前有效设计索引**。`runtime-v3-authoritative-design.md` 是总体权威；下列具体设计保持当前有效边界，
实现状态、提交和验收结果记录在路线图与 `docs/audit/`。V2 设计资料只保留在 Git 历史或本机忽略归档中。

| 文档 | 内容 |
| --- | --- |
| [agent-harness-blueprint.md](agent-harness-blueprint.md) | Harness、Role、委派、上下文、记忆与多 Agent 边界 |
| [benchmark-adapter-boundary.md](benchmark-adapter-boundary.md) | 声明式 Benchmark/Evaluator/Oracle 扩展合同 |
| [capability-pack-sdk.md](capability-pack-sdk.md) | 外部 Capability Pack entry-point 与 provider 合同 |
| [capability-result-test-matrix.md](capability-result-test-matrix.md) | 跨领域结果、normalizer、页面与测试矩阵 |
| [first-run-single-page-onboarding-design.md](first-run-single-page-onboarding-design.md) | 首次启动 readiness、模型/环境引导与项目交接 |
| [frontend-experience-blueprint.md](frontend-experience-blueprint.md) | 前端布局、Run 可视化、响应式与本地化契约 |
| [g51a-cross-domain-golden-trace-design.md](g51a-cross-domain-golden-trace-design.md) | 跨领域 golden trace 与故障注入基线 |
| [g51b-domain-holdout-and-agent-path-design.md](g51b-domain-holdout-and-agent-path-design.md) | 领域 holdout、Role 覆盖与 Agent 路径验证 |
| [g52a-security-isolation-and-resource-boundary-design.md](g52a-security-isolation-and-resource-boundary-design.md) | Scope、审批、记忆、秘密、材料与资源隔离边界 |
| [g52b-concurrency-lease-cleanup-and-staging-boundary-design.md](g52b-concurrency-lease-cleanup-and-staging-boundary-design.md) | 并发、lease、清理证明与 staging 边界 |
| [g53a-performance-cache-context-cost-baseline-design.md](g53a-performance-cache-context-cost-baseline-design.md) | 性能、缓存、上下文水位与成本基线 |
| [g53b-sustained-pressure-and-slo-ratchet-design.md](g53b-sustained-pressure-and-slo-ratchet-design.md) | 持续作业压力、恢复、retention 与 SLO ratchet |
| [g54a-local-lab-live-acceptance-design.md](g54a-local-lab-live-acceptance-design.md) | 本地授权靶场真实运行验收设计 |
| [g54b-external-live-acceptance-design.md](g54b-external-live-acceptance-design.md) | 外部平台、云、OSINT 与 MCP 的可选 live 边界 |
| [g54c-domain-presentation-closure-design.md](g54c-domain-presentation-closure-design.md) | 领域结果在项目、任务与报告中的展示收口 |
| [g54c-domain-result-cards.md](g54c-domain-result-cards.md) | 领域 typed result 卡片与检查器映射 |
| [g54p-agent-execution-context-design.md](g54p-agent-execution-context-design.md) | Agent 执行上下文与产品任务提示投影 |
| [g54p-product-experience-and-integration-design.md](g54p-product-experience-and-integration-design.md) | 产品页面、任务入口与真实 API 集成体验 |
| [g54p-sustained-operation-visibility-design.md](g54p-sustained-operation-visibility-design.md) | 持续作业等待、恢复与可视化边界 |
| [g55a-capability-matrix-architecture-closure-design.md](g55a-capability-matrix-architecture-closure-design.md) | 能力矩阵、架构边界与扩展闭包要求 |
| [h-m1-configuration-registry-design.md](h-m1-configuration-registry-design.md) | Preset、Role、TargetContext、ContinuityMode 与提示组合 |
| [h-m2-agent-instance-delegation-design.md](h-m2-agent-instance-delegation-design.md) | AgentInstance、委派、并发、清理与恢复合同 |
| [h-m3-base-tools-and-authorization-design.md](h-m3-base-tools-and-authorization-design.md) | 常驻基础工具、工具授权与环境 preflight |
| [h-m3-progressive-disclosure-design.md](h-m3-progressive-disclosure-design.md) | Capability/Skill 渐进发现、激活与稳定前缀 |
| [h-m3-sustained-operation-design.md](h-m3-sustained-operation-design.md) | Durable Sustained Operation 与 lease fencing |
| [h-m4-context-compaction-design.md](h-m4-context-compaction-design.md) | 上下文身份、append-only 历史、压缩与缓存重放 |
| [h-m4-memory-isolation-design.md](h-m4-memory-isolation-design.md) | 分层记忆、可信度、隔离、过期与软删除 |
| [h-m5-competition-headless-design.md](h-m5-competition-headless-design.md) | ChallengeSession、官方 evaluator 与 headless 交付 |
| [h-m5-live-context-sustained-design.md](h-m5-live-context-sustained-design.md) | 冻结的 live-context RoE、审批与持续运行策略 |
| [h-m6-harness-metrics-design.md](h-m6-harness-metrics-design.md) | Harness、缓存、委派、记忆与恢复指标合同 |
| [h-m6-r1-golden-fault-gate.md](h-m6-r1-golden-fault-gate.md) | 离线 golden/fault replay 门禁 |
| [operator-environment-and-external-tool-registry-design.md](operator-environment-and-external-tool-registry-design.md) | 执行环境 overlay、外部 CLI 与 MCP 工具清单 |
| [operator-tools-projection-and-domain-depth-design.md](operator-tools-projection-and-domain-depth-design.md) | 工具清单投影、领域深度与 readiness 表达 |
| [product-blueprint.md](product-blueprint.md) | 产品实体、页面、导航、资源与结果归属 |
| [r0-design-decisions.md](r0-design-decisions.md) | D-01 至 D-10 已冻结的架构与产品决策 |
| [r0-implementation-roadmap.md](r0-implementation-roadmap.md) | 当前路线、依赖、阶段状态与发布门禁 |
| [r2-product-data-foundation-design.md](r2-product-data-foundation-design.md) | 项目、WorkSession、资源策略与 read model |
| [r3-product-workbench-design.md](r3-product-workbench-design.md) | 统一工作台、导航与产品 API 消费边界 |
| [r3.6-web-intel-and-knowledge-retrieval.md](r3.6-web-intel-and-knowledge-retrieval.md) | Web Intel 解析、BM25 默认检索与可选后端 |
| [r4.0-model-and-project-input-foundation.md](r4.0-model-and-project-input-foundation.md) | 模型网关、项目输入、材料与缓存预算基础 |
| [r5-agent-harness-benchmark-remediation-design.md](r5-agent-harness-benchmark-remediation-design.md) | Benchmark 驱动的目标绑定、隔离与预算收口 |
| [r5-local-benchmark-sustained-pilot-design.md](r5-local-benchmark-sustained-pilot-design.md) | 本地 evaluator 与跨进程持续运行试验 |
| [r5-local-live-validation-campaign-design.md](r5-local-live-validation-campaign-design.md) | 有界本地 live 验证策略与退出条件 |
| [r5.0-final-maturation-and-release-design.md](r5.0-final-maturation-and-release-design.md) | 最终成熟度、能力矩阵与发布冻结设计 |
| [remote-kali-workspace-sync-design.md](remote-kali-workspace-sync-design.md) | 远端 Kali workspace 增量镜像、冲突与回读 |
| [repository-architecture.md](repository-architecture.md) | 仓库目录、模块所有权与依赖方向 |
| [runtime-v3-architecture.md](runtime-v3-architecture.md) | Runtime V3 实现不变量与边界 |
| [runtime-v3-authoritative-design.md](runtime-v3-authoritative-design.md) | Runtime V3 总体设计与验收权威 |
| [runtime-v3-operator-budget-extension-design.md](runtime-v3-operator-budget-extension-design.md) | 同一 Run 的原子预算补充、审计与恢复 |
| [steady-state-task-onboarding-design.md](steady-state-task-onboarding-design.md) | 可复用 adapter profile、任务 manifest 与预检 |
| [v3.1-productization-design.md](v3.1-productization-design.md) | V3.1 文档、构建、仓库治理与发布边界 |
| [v3.1.2-foundation-and-challenge-orchestration-design.md](v3.1.2-foundation-and-challenge-orchestration-design.md) | 基础能力修复、挑战级建模、角色路由与并行编排边界 |
| [v3.1.3-verified-progress-and-target-recovery-design.md](v3.1.3-verified-progress-and-target-recovery-design.md) | 可验证进展预算调度、远程靶场生命周期与恢复边界 |
| [v3.1.4-proof-graph-context-and-obligation-search-design.md](v3.1.4-proof-graph-context-and-obligation-search-design.md) | 证明图工作记忆、义务投影与后续证明义务搜索边界 |
| [v3.1.5-stable-closure-and-benchmark-ablation-design.md](v3.1.5-stable-closure-and-benchmark-ablation-design.md) | V3.1.2–3.1.4 稳定收口、受控 Benchmark A/B 与分发验收入口 |
| [v3.2.1-runtime-trace-observability-design.md](v3.2.1-runtime-trace-observability-design.md) | V3.2.1 模型交互、工具日志、Trace Explorer 与历史 Trace 挖掘 |
| [v3.2.2-deterministic-guidance-tool-rag-reassessment-design.md](v3.2.2-deterministic-guidance-tool-rag-reassessment-design.md) | V3.2.2 确定性链、Tool RAG、停滞重评估、录制与清室复测 |
| [v3.2-task-solving-harness-blueprint.md](v3.2-task-solving-harness-blueprint.md) | V3.2 Planner–Dispatcher–Worker、Fact/Intent 图、确定性链、预算与证明搜索蓝图 |
| [v4.0-r4-product-capability-experience-design.md](v4.0-r4-product-capability-experience-design.md) | 产品能力、评估体验、结果与可视化总体设计 |
| [v4.1-assessment-plan-and-surface-foundation-design.md](v4.1-assessment-plan-and-surface-foundation-design.md) | 评估计划、WorkItem 与攻击面基础 |
| [v4.2-run-analytics-and-process-design.md](v4.2-run-analytics-and-process-design.md) | Run 分析、过程指标与缓存/成本投影 |
| [v4.3-reports-and-evidence-design.md](v4.3-reports-and-evidence-design.md) | 报告、证据阅读与交付内容设计 |
| [v4.4-unified-resource-catalog-design.md](v4.4-unified-resource-catalog-design.md) | 项目资源目录、策略矩阵与健康状态 |
| [v4.5-system-settings-and-global-policy-design.md](v4.5-system-settings-and-global-policy-design.md) | 系统设置、全局策略、预算与准入 |
| [v4.6-wave-a-capability-design.md](v4.6-wave-a-capability-design.md) | Recon、Web/API、密码学与 Host/AD 能力扩展 |
| [v4.7-wave-b-capability-design.md](v4.7-wave-b-capability-design.md) | Cloud、供应链、反向与取证能力扩展 |
| [w4-strict-unseen-and-release-freeze-design.md](w4-strict-unseen-and-release-freeze-design.md) | 严格未见集边界与发布冻结规则 |
