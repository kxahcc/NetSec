# 产品与架构

NetSec Agent Runtime V3 是一个面向授权安全任务的统一自主 Agent 平台。它的设计目标不是把某个靶场
写成固定流程，而是让模型在同一 Runtime 内探索不同任务，同时由平台保有安全、证据和交付权威。

## 分层

```text
Web 控制台 / Portable CLI / FastAPI 产品 API
                     |
               Runtime V3 Kernel
  model decision -> action contract -> ToolRuntime
                     |
  Capability Packs / Roles / Skills / Execution Environment
                     |
  canonical SQLite events + artifacts + evidence + verdicts + reports
```

### 核心 Runtime

核心负责模型循环、动作合同、上下文、工具调度、委派、预算、检查点、证据身份、终态与结算。
它只依赖抽象端口；Kali、Docker、浏览器、Knowledge、Security Pack 或具体竞赛 Adapter 都位于核心之外。

核心的最小依赖保持轻量：仅安装核心 wheel 时，控制面、前端、知识服务或安全工具包不存在是合法状态，
相关能力应显示为 unavailable，而不是让核心无法启动。

### 外围能力

- **Capability Pack**：领域能力实现与声明式注册；
- **Adapter**：把比赛/benchmark 的目标、提交和官方 Evaluator 接入统一 Run；
- **Execution Environment**：决定 Shell、进程、浏览器、Python 与 workspace 实际在哪里运行；
- **Knowledge / Memory 服务**：提供可引用知识与跨 Run 记忆；
- **Control Plane / Web**：项目、授权、持久状态、设置、审计与可视化产品面。

外围能力通过稳定合同接入，不反向修改 Kernel、Judge、结算或前端特例。

## 为什么模型决策与平台权威分离

模型擅长探索、选择工具、组合机制和处理未知目标；它不理解也不能自行授予授权，更不能替代真实工具
执行或独立证据校验。因此：

- 模型拥有目标探索、机制选择、工具选择和 claim 范围；
- 平台拥有 Scope、审批、身份、产物、证据、覆盖债务、终态、结算和交付权威；
- 对同一 claim 只能产生一个 canonical Finding，文字叙述不能覆盖平台终态。

这使 Agent 保持开放智能，同时使安全操作和结果可审计。

## 持久化与恢复

Run 的真实状态由追加式事件流表达，SQLite 是默认持久层；Artifact、Evidence、报告和长期记忆分别有
稳定身份和来源。暂停、取消、崩溃和重启通过 checkpoint、lease/fencing 与幂等事件恢复，不重新执行
已完成动作。

## 依赖方向

`agent/runtime` 与 `agent/kernel` 不得依赖具体控制面、前端、Kali、Docker、浏览器或 Knowledge 栈。
工程目录归属见 [repository-architecture.md](../design/repository-architecture.md)，分层约束由
`tests/guard` 与分发边界测试守护。

