# 架构与产品决策记录

本目录用于快速定位已经冻结或仍有效的技术、产品和工程决策。决策正文仍由权威设计、ADR 或设计文档拥有，
本页只做索引，不复制第二份规范。

## 当前重要决策

| 决策主题 | 当前状态 | 权威记录 |
| --- | --- | --- |
| Runtime V3 单一执行面、事件真值、权限与模型边界 | 已冻结 | [Runtime V3 ADR](../runtime-v3-contracts/29-runtime-v3-adr.md) |
| 官方 Evaluator 回执与已验证结果 | 已确认 | [ADR-0001 Official Evaluator Results](0001-official-evaluator-results.md) |
| 可验证进展预算与远程靶场恢复 | 已确认 | [ADR-0002 Verified Progress and Target Recovery](0002-verified-progress-and-target-recovery.md) |
| 证明图工作记忆与义务投影 | 已确认 | [ADR-0003 Proof Graph Working Memory](0003-proof-graph-working-memory.md) |
| Task-Solving Harness 与 TaskBoard 边界 | 已确认 | [ADR-0004 Task-Solving Harness](0004-task-solving-harness.md) |
| 权限层级与术语（model/platform/scope/evidence） | 已冻结 | [Authority and Glossary](../runtime-v3-contracts/00-authority-and-glossary.md) |
| D-01–D-10 产品/工程决策 | 已确认 | [R0 Design Decisions](../design/r0-design-decisions.md) |
| 模型负责决策、平台负责证据与边界 | 已冻结 | [总体设计与验收规范](../design/runtime-v3-authoritative-design.md) |
| 产品实体、页面与结果归属 | 当前有效 | [Product Blueprint](../design/product-blueprint.md) |
| Agent 上下文、委派、记忆与交付 | 当前有效 | [Agent Harness Blueprint](../design/agent-harness-blueprint.md) |
| 项目材料、模型网关与缓存/预算边界 | 当前有效 | [R4.0 Foundation](../design/r4.0-model-and-project-input-foundation.md) |
| 单管理员本地认证 | 已确认 | [V3.0.0 Baseline Audit](../audit/v3.0.0-release-baseline-audit.md) 与认证合同/测试 |
| V3.1 产品化与文档体系 | 当前有效 | [V3.1 Productization Design](../design/v3.1-productization-design.md) |

## 新决策的记录规则

1. 架构/接口/运行时决策优先更新所属设计或合同，并在需要交叉追溯时增加一份小型 ADR；
2. 已确认且有历史价值的取舍记录：状态、背景、决策、选择原因、考虑过的替代、影响/限制、实现入口、后续替代关系；
3. 日期、提交号、门禁结果和失败复盘写 `docs/audit/`，不写进长期设计正文；
4. 被替代的决策保留历史身份并明确 replacement link，不直接删除历史；
5. 产品用户无需阅读研发决策即可使用系统；开发者和维护者从本索引进入。

