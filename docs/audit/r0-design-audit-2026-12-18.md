# R0 整体设计审计（2026-12-18）

状态：R0 文档包已完成内部审计；R0 尚未退出，等待操作员确认 D-01 至 D-08。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](../design/product-blueprint.md)、
[`agent-harness-blueprint.md`](../design/agent-harness-blueprint.md)、
[`capability-result-test-matrix.md`](../design/capability-result-test-matrix.md)

## 1. 审计范围与方法

本轮审计比较：

- 产品蓝图的 Project / WorkSession / Run / AgentInstance / Preset / Role / 资源与页面边界；
- Harness 蓝图的常驻基础工具、渐进披露、上下文/缓存、四层记忆、Prompt/Description Registry、多 Agent 调度和竞赛/headless 路径；
- 能力结果与测试矩阵的域覆盖、结构化结果要求、页面映射和测试层；
- 现有 Runtime V3 合同/代码基础与 Competition/ChallengeSession 现有能力。

本轮未开始业务代码，不启动 live run，不把设计文档计为功能实现。

## 2. 设计一致性审计

| 审计项 | 结果 | 说明 |
| --- | --- | --- |
| Run 是唯一执行/证据/终态单元 | 通过 | 一个 Run 内可包含多个 AgentInstance；子实例共享 Run 事件/证据/审批/清理，不能成为第二真相 |
| 多角色调度与 Preset×Role 组合 | 通过 | 根绑定冻结；子实例按 Preset/Role/ProjectPolicy/RunContract/Environment 解析自身 EffectiveAgentProfile；策略限制可委派角色/Preset/深度/预算 |
| 专业模式可不经过 main 直接指定起始 Preset/Role | 通过 | 专业模式选择已有项目、起始 Preset/Role、交付/验收契约，并保留调度能力 |
| Agent 对话默认由 main 组织 | 通过 | 自由入口不强制表单；main 可自行用基础工具或按需调度专业角色 |
| 常驻基础工具层 | 通过 | shell/bash、Python/QuickJS、文件、artifact.read、HTTP/browser、控制动作和发现入口在环境/策略允许时常驻；Preset/Role 不能靠隐藏工具伪装安全 |
| 专业工具渐进披露与召回 | 通过 | 能力目录 -> 搜索 -> 激活 Pack 原生 schema -> artifact/evidence 下钻；激活尽量粘性以保缓存 |
| Skills/知识渐进召回 | 通过 | 目录/推荐 -> 激活正文 -> 资源/来源；Skill 是方法指导不是固定 workflow |
| 组织者/专业上下文隔离 | 通过 | 父只接收结构化回执和证据指针；原始工具输出留给子实例/同一 Run 证据日志，可按需下钻 |
| 上下文/缓存策略 | 通过 | 稳定前缀 + 追加原生历史 + 有界尾部 + artifact 指针 + checkpoint 压缩；稳态缓存 >=90% 为门禁 |
| 分层记忆与信任 | 通过 | AgentInstance working / WorkSession / Project / Global 四层；目标/工具内容不能自动成为可信项目事实；竞赛默认关闭跨 Run 记忆 |
| Prompt/Description Registry | 通过 | 作用域、受众、版本、hash、兼容与冻结；禁止目标/benchmark 特判和固定 workflow |
| 竞赛/headless 端到端 | 通过 | 同一 Runtime/Kernel/AgentInstance 架构；main 读题、调度多角色、调用基础/专业工具、提交官方 Evaluator、消费反馈并循环至真实终态；不新建第二套执行路径 |
| 能力结果与测试映射 | 通过（初稿） | 每个域列出已有依据、目标结构化结果、页面、测试层与待补缺口；具体 provider/domain 细节仍需 R1+ 模块设计 |
| 与 Runtime V3 权威不冲突 | 通过 | 明确 Kernel/Judge/Evaluator/终态不改；Preset/Role/AgentInstance 是 Harness/产品持久化层；Benchmark 不是项目级模式 |

## 3. 与当前代码基础的差距（R1/R2 任务）

### 3.1 Preset/Role 组合与 EffectiveAgentProfile

当前 `AgentProfileSpec` 同时携带 role、mission guidance、Skills、tool/context/memory/delegation policy。
R0 设计把它拆为目标组合输入 Preset × Role × ProjectPolicy × RunContract × Environment；
`AgentProfileSpec` 可继续作为解析后冻结合同，但 Preset 配置目录、组合解析、版本冻结和子实例
profile 需要专门实现与测试。

### 3.2 AgentInstance 与委派结果

现有 `DelegationPolicy`、`DelegationRequest`、`DelegationResult` 和
`InProcessDelegationPort` 证明同一 Kernel 委派子任务的方向可行；但当前委派：

- 主要同步/单次返回，缺少完整 AgentInstance 树、父/子深度和实例 provenance；
- `DelegationResult` 目前只有 status/summary/key_findings/steps/token/model 等，缺少
  evidence_refs/artifact_refs/unresolved_gaps/blocking_reason 等结构化回执；
- 并发/租约/同目标副作用/取消传播/预算合并还需要 H-M2 设计；
- 父上下文隔离与按需下钻（evidence/artifact）需进入 ContextBuilder/产品 API 合同。

### 3.3 工具渐进披露与基础层

当前 `CapabilityPackRegistry` 已具备 `capability.search`、Pack 激活和 provider preflight，
`RuntimeV3ContextBuilder` 已提供 capability health/active capabilities；但 R0 要求进一步明确：

- 常驻 BaseTools 与 Pack 的边界、环境不可用/策略拒绝原因；
- 激活后 Pack schema 的粘性和缓存策略；
- 工具描述合同、版本/hash、Skill/Tool/Description 注册表；
- 竞赛/多 Agent 下每个 AgentInstance 的独立激活状态。

### 3.4 上下文与记忆

当前 ContextBuilder 已有稳定前缀、近期观察、evidence/artifact pointer、角色目录和有限记忆召回；
`SQLiteMemoryPort` 以 scope_key/target 存储摘要。但 R0 的差距是：

- 需要 AgentInstance/WorkSession/Project/Global 四层明确作用域，当前实现不足以区分；
- 目标/工具内容可信提升、竞赛关闭跨 Run 记忆、删除/过期/来源追踪需正式合同；
- 多 Agent 上下文隔离、父子回执和下钻指针需进入 Run/项目读模型；
- 稳态 prefix/tool-schema/历史缓存的算法与 >=90% 指标需固化测试。

### 3.5 竞赛/headless

现有 `CompetitionHarness` / `ChallengeSessionManager`、Adapter/Evaluator 和 Runtime V3 事件存储
提供了隔离、时限、取消、恢复和官方 evaluator 路径的基础；但 R0 新增的
`main` 多 Agent 调度、Preset/Role 组合、Pro 竞赛/CTF/Benchmark 全自动读题-解题-提交循环、
结果 bundle 和与专业任务/项目投影的映射尚未实现，需要 H-M5 详细设计。

### 3.6 产品页面与结果投影

`docs/design/product-blueprint.md` 的产品页面/WorkSession/ProjectResourcePolicy/Project 读模型
仍未实现；本轮通过线上页面审计和 `r0` 设计已确认，不应在没有 R1/R2 数据基础前启动页面重写。

## 4. 当前未闭合的 R0 决策

`r0-design-decisions.md` 的 D-01 至 D-08 尚未由操作员确认，重点包括：

- Preset 初始目录与 competition 是否独立 Preset；
- 子实例是否可选 Preset、并行/写操作策略；
- 全局模型配置与 Preset 的边界；
- 记忆共享/可信提升与竞赛关闭范围；
- Headless 竞赛官方提交授权；
- 常驻基础工具策略拒绝语义；
- 新项目资源默认 fail-closed 及 Prompt/Description 定制边界。

## 5. 审计结论与下一步

**R0 文档包内部一致，整体设计方向通过内部审计；R0 状态为“待操作员决策确认”，不是完成/冻结。**

操作员确认/调整 D-01 至 D-08 后：

1. 更新 `r0-design-decisions.md` 结论与本审计状态；
2. 冻结 R0 并进入 H-M1（配置/注册表）和 H-M2（AgentInstance/委派）详细设计；
3. 之后再进入 R1 实现和 H-M3/H-M4 上下文/记忆/工具渐进披露验证；
4. 页面前端只有在项目/Harness 合同和 API/read model 通过审计后进入 R3。

本轮未修改业务代码、未启动 live run。
