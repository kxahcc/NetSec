# ADR-0007：LangGraph / LangChain 作为 V2 Agent 框架路线

状态：Accepted
日期：2026-07-23

## 背景

V2 已经落地了 Scope、Evidence、Policy、Handoff、Knowledge、Skill、Tool Runtime、Recovery、Report 和 Web 控制面等一方业务边界。但当前 Agent 编排、上下文拼装、Memory、工具调用 glue、多 worker 调度和 V1 Host loop 仍有大量手写实现。继续扩大手写 Agent 框架会带来维护复杂、行为不稳定、bug 修复困难和框架能力缺失等风险。

用户明确要求系统整体向成熟 Agent 开发靠拢，V1 Host 不再视为独立旧版本，而是当前系统中的 Stage 2 Host Pentest 阶段；除 `present` legacy 输出语义外，V1 中不成熟、不灵活或与 V2 架构冲突的实现都应迁移。

## 决策

- V2 Agent 层采用“NetSec 一方业务边界 + LangGraph/LangChain 框架能力”的路线。
- LangGraph 承接：
  - Supervisor 状态图；
  - Web Asset Intelligence 多 worker；
  - Host Pentest L1/L2/L3/Command Primitive/L4/L5 阶段图；
  - retry、repair、fork、resume、human gate、checkpointable control flow；
  - 复杂、迭代式、长任务 Agent 的全局 State、分支、断点和中断恢复；
  - worker pool / 多 Agent 状态路由。
- LangChain 承接：
  - PromptTemplate；
  - ChatModel / provider adapter glue；
  - Tool / function calling wrappers；
  - retriever / Document / Runnable / LCEL；
  - Memory 与 context window 的框架适配。
- NetSec 保留一方主权：
  - ScopeGuard、PolicyEngine、Human Gate；
  - EvidenceStore、证据等级和报告语义；
  - ToolRegistry、native Tool Runtime、parser 和安全审计；
  - Knowledge trust/TTL/citation；
  - Skill lifecycle、脱敏、secret/evidence/duplicate checks；
  - Control Plane API、contracts、Web UI 和恢复模型。

## 影响

- `services/agent-framework/` 成为框架适配层，先提供状态检测、canonical graph spec、迁移计划、LangGraph 编译入口和 LangChain adapter。
- 现有手写 Agent Runtime Registry 作为事件溯源状态源保留，但调度和复杂控制流逐步由 LangGraph backend 接管。
- V1 `RunOrchestrator` 不再继续扩大为 monolith；Host Pentest 主路径逐步拆成 LangGraph nodes。`present` legacy 单独冻结。
- Kali 本地工具仍是 native Tool Runtime，不直接裸露为任意 LangChain tool；LangChain 只包装 bootstrap tools，并继续通过 NetSec policy/evidence 执行链。
- 框架化迁移是全面增强，不得减少原规划中的 Web/API 攻击面、Host 深测、Knowledge、Skill、Evidence、Human-in-the-Loop、断点续跑、工具修复和报告能力；新增子 Agent 或状态流程变更应优先通过 graph spec/subgraph/node handler 扩展。

## 非目标

- 不把 NetSec 业务边界重写成 LangChain demo。
- 不让 LangGraph 直接绕过 Scope、Evidence、Policy 或 Human Gate。
- 不一次性重写 Host Pentest 全部能力，避免丢失 V1 已验证 proof-loop 行为。
