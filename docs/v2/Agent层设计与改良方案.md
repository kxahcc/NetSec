# NetSec Agent 层设计与改良方案

状态：V2 设计文档  
用途：统一说明前半段 Web 资产智能体、后半段 Host Pentest Agent、知识库、Skill、工具调用、MCP/函数调用与 Web 控制面的协作方式。  
定位：这是给“agent 怎么工作”单独冻结的一份设计，不替代 `NetSec Agent V2系统需求与设计.md`，而是把 agent 层细节展开。

## 1. 设计目标

V2 的 agent 层不是单纯“加一个更大的模型”，也不是把一串脚本包装成自动化流程。它要解决的是：

- 模型如何稳定地知道当前该看什么、用什么、停在哪一步。
- 知识库、联网信息和 Skill 如何成为可维护的运行时能力，而不是散落在 prompt 里的文本。
- 工具调用如何避免乱用、重复试错和上下文污染。
- 旧 V1 Host Pentest Agent 如何补齐知识、Skill、工具路由和 Web 管理能力，同时不破坏 `present` legacy。
- 前半段 Web 入口和后半段 Host 深测如何共享同一套语言、状态、证据和 UI。

核心原则：

```text
LLM 负责判断，agent 基座负责记忆、工具、证据、边界和恢复。
```

## 2. 统一 agent 基座

前半段和后半段不是两套割裂产品，而是同一套 agent substrate 的两个阶段。

```mermaid
flowchart TD
  U["Operator / Web UI"] --> CP["Control Plane"]
  CP --> W["Web Asset Intelligence Agent"]
  CP --> H["Host Pentest Agent"]

  CP --> K["Knowledge Gateway"]
  CP --> S["Skill Registry / Distiller"]
  CP --> E["Evidence / Session / Recovery"]
  CP --> R["Readiness / Flow / Report"]
  CP --> M["Model Provider / Key Config"]

  W --> A["Discovery / Normalize / Boundary / Safe Validation"]
  H --> V["V1 Host runtime adapter"]
  A --> E
  V --> E
  K --> CP
  S --> CP
  R --> CP
```

统一之处不在“每个 agent 都长得一样”，而在于它们共享：

- 同一套契约
- 同一套证据模型
- 同一套知识/Skill 语义
- 同一套模型配置入口
- 同一套 UI 视图

## 3. 知识库：可维护、可引用、可停用

知识库不是给模型喂长文，而是给模型喂“带出处的可执行认知”。

### 3.1 知识源分层

- 内置审核知识：`knowledge/`
- 运行时可维护知识：`runtime/knowledge-sources/`
- 联网临时知识：外部搜索结果，统一视为不可信上下文

### 3.2 知识对象要求

每个知识源都应该带：

- `source_id`
- `source_type`
- `status`
- `trust_level`
- `ttl`
- `uri`
- `content_sha256`
- `citation`
- `applies_to`

### 3.3 检索方式

当前实现已经支持文件型 registry 和 catalog，后续生产态切到 PostgreSQL/pgvector，但 API 语义不变。

检索流程建议固定为：

1. 先按技术栈、阶段、服务、漏洞族过滤。
2. 再按可信度、TTL、来源类型筛选。
3. 再输出短片段和引用。
4. `direct_http` 联网来源只做带引用的不可信上下文，不直接升级为成功证据。

### 3.4 对 LLM 的使用方式

知识库进入上下文时，不直接塞全文，而是生成：

- 结论摘要
- 引用片段
- 适用条件
- 可信度/TTL

这样模型知道“为什么看这个知识”，而不是只看到一堆文档标题。

## 4. Skill：成功经验的可审计复用

Skill 不是 checkpoint，也不是脚本包，而是“已验证经验”的可复用版本。

### 4.1 生命周期

`draft -> approved -> deprecated / rejected`

### 4.2 生成方式

成功路径结束后，Skill Distiller 会把：

- 推理模式
- 工具序列
- 失败修复方式
- 证据标准
- 适用场景

整理成 `SKILL.md` + `DISTILLATION.json`。

### 4.3 运行时使用方式

运行前和阶段切换时，agent 会做 Skill 推荐：

- 按技术栈
- 按服务类型
- 按漏洞族
- 按风险模式
- 按当前阶段

用户可在 Web UI 中选择，也可让系统自动推荐后再确认。

### 4.4 与 checkpoint 的区别

- checkpoint：恢复同一 run
- Skill：复用到下一次新 run

这是两条完全不同的数据线。

## 5. 工具调用：内置 Tool Runtime / 外部 MCP Connector / Policy / Parser

工具调用是 agent 系统最容易“变成玩具”的部分，所以要分层。

### 5.1 结构

```text
LLM
  -> tool schema / function schema
  -> tool_call
  -> Native Tool Runtime / ToolRegistry
  -> PolicyEngine / ScopeGuard / Gate
  -> Executor
  -> Parser / Observation
  -> Evidence / Session
```

外部 MCP Server 作为 operator-provided connector 接入：先配置、只读 probe、导入 tool schema、审核角色/阶段/风险/可见性，再进入模型可见 catalog。Kali 本地工具、shell/file/search/scanner、Knowledge、Skill 和 Host runtime helper 属于平台内置 function tools / native adapters。

### 5.2 模型可见工具

模型不应该一上来就看到全部内部工具，而是只看到当前阶段可见的能力：

- `tool_search`
- `tool_detail`
- `resource_read`
- `prompt_get`
- `tool_call`

这些 bootstrap 工具负责发现、查看和执行具体能力。

### 5.3 执行链

1. 模型先搜索当前阶段可见能力。
2. 必要时加载工具详情、资源或 prompt。
3. 通过 `tool_call` 发起 registered native adapter 或已审核 external MCP tool。
4. Tool Runtime 执行 proposal pre-flight，校验 scope、risk、quota、evidence、Human Gate 和 role tool budget。
5. Executor 或 external MCP client 执行动作。
6. Parser / Observation Packet 把结果变成结构化观察、失败分类和证据候选。
7. 原始输出进证据/审计，面向模型只返回摘要、引用、repair hint 和下一步约束。

### 5.4 工具失败怎么处理

失败不是简单报错结束，而是进入修复闭环：

- 工具缺失
- 参数不对
- 权限不够
- 目标不适用
- 证据不足
- 结果不稳定

系统应优先让模型：

1. 重新查工具能力
2. 看工具 detail
3. 结合知识/Skill 找修复方式
4. 再试

## 6. 用成熟框架还是自己写

这里的策略已经从“可逐步考虑成熟框架”调整为“必须框架化迁移”。前面已经手写出的 Scope、Evidence、Tool Runtime、Knowledge、Skill、Recovery 和 Control Plane 契约继续保留；Agent 编排、Prompt、工具 glue、RAG/Memroy glue、复杂状态图和多 worker 路由逐步迁到 LangGraph/LangChain。

### 6.1 不该动的层

这些层应该保持第一方、自有契约：

- 控制面 API
- 数据契约
- 证据/恢复/审计
- 资产图与 scope gate
- Web UI

### 6.2 可以替换的层

这些层必须接入成熟框架或图式编排：

- planner / graph backend：LangGraph
- sub-agent / worker 路由：LangGraph
- Host Pentest L1/L2/L3/Command Primitive/L4/L5 状态图：LangGraph
- tool selection orchestration：LangChain Tool + NetSec Tool Runtime wrapper
- prompt templates：LangChain PromptTemplate
- memory / retrieval glue：LangChain Runnable / retriever / Document adapters
- chain / LCEL：用于 context build、retrieval、planning、evidence judge 等可组合链路

### 6.3 设计策略

框架迁移方式：

- 当前手写 loop 不继续扩大，只作为过渡实现。
- 新增 `netsec_agent_framework` 作为框架适配层，承接 LangGraph/LangChain。
- 不把框架 API 直接暴露到控制面契约里，避免以后升级框架时牵连 API/UI。
- LangGraph/LangChain 负责“怎么跑”；NetSec contracts / stores / policies 负责“能不能跑、证据怎么算、状态怎么审计”。

可考虑的方向是：

- 保留第一方 contracts / stores / policies
- 允许 planner backend 可插拔
- 让框架只负责“怎么跑”，不负责“数据长什么样”

这样最稳。

## 7. V1 Host Pentest Agent 的改良方向

V1 的问题不是“不够能打”，而是它还缺少真正成熟 agent 必需的外围能力。

### 7.1 要补的东西

- 知识库接入
- Skill 加载与推荐
- 工具能力发现
- 工具调用修复闭环
- 更细的上下文裁剪
- Web UI 管理入口
- 可追溯的模型配置
- 更完整的 recovery / resume / evidence sync 链路

### 7.2 改良方式

Host Pentest Agent 的 V2 主路径可以改造 V1 中不合理、手工化或与成熟 agent substrate 冲突的部分。保留的是 `present` legacy 输出语义和既有能力资产，不保留内部 MCP 化、固定实验路径、手工 export、上下文过载、工具裸调用等早期原型形态。

改良方向：

- 把运行时知识和 approved Skills 注入 prompt/context
- 把工具调用改成“先发现、再选择、再执行、再复盘”
- 把失败观察接到 critic / flow judge / repair loop
- 把 run/session/evidence 通过 control plane 镜像出来
- 把本地 Kali 工具、shell、文件、搜索、Metasploit、listener 和 helper 统一放进 native Tool Runtime
- 把 MCP 保留为 external connector，只有用户配置、probe、审核后的 server tool 才进入模型可见目录

### 7.3 与 `present` 的关系

`present` 保持 legacy 冻结，不能因为 V2 升级而漂移。

V2 主路径要改：

- 新入口
- 新控制面
- 新知识/Skill/Readiness/报告视图
- 新 handoff 流程
- Host runtime 的工具目录、上下文加载、模型预算、失败修复、证据同步和恢复链路

不改：

- `present` 的旧输出语义
- 既有可复用 Host 渗透能力中经过验证的证据标准和安全 gate

## 8. Web UI 如何管理前后两块

Web UI 不只是看板，它是 agent 基座的可视化控制面。

它应该统一管理：

- Engagement / scope
- 资产发现
- Web surface
- Readiness
- 模型 provider/key
- Knowledge catalog
- Skill drafts / approved Skills
- Host runs / recovery / evidence sync
- 报告预览

这意味着：

- 前半段 Web Agent 的状态可见
- 后半段 V1 Host Agent 的状态可见
- 两边共享同一份事件、证据和报告语言

用户不需要记两套系统。

## 9. 一条标准 agent 流

```mermaid
sequenceDiagram
  participant O as Operator
  participant UI as Web UI
  participant CP as Control Plane
  participant K as Knowledge
  participant S as Skill
  participant A as Agent Runtime
  participant T as Tool/MCP
  participant E as Evidence/Session

  O->>UI: Create engagement
  UI->>CP: scope / provider / target
  CP->>K: load relevant knowledge
  CP->>S: recommend skills
  CP->>A: build runtime context
  A->>T: tool_search/tool_detail/tool_call
  T->>E: write evidence
  A->>CP: report observations / failures
  CP->>UI: show readiness / flow / report
```

## 10. 推荐的实现顺序

接下来最应该补的是这几块：

1. V1/Host 运行时接入 Knowledge search。
2. V1/Host 运行时接入 approved Skill 加载。
3. 增强 tool_search / tool_detail / resource_read 的可见性。
4. 强化失败归因和工具修复闭环。
5. 把旧 Host runtime 事件、证据、恢复信息统一暴露到 Web UI。
6. 再考虑是否把 planner / sub-agent backend 逐步切到更成熟的 graph 框架。

## 11. 统一原则

前半段和后半段必须保持统一的原因很简单：

- 同一套知识
- 同一套 Skill
- 同一套模型配置
- 同一套证据
- 同一套审计
- 同一套 UI

差别只在阶段职责不同：

- 前半段负责“发现和确认”
- 后半段负责“验证和深测”

这就是 V2 要达成的成熟 agent 架构。
## 12. Agent Cockpit：自然语言启动与确认式推进

V2 的默认入口应是对话式 Agent Cockpit，而不是让操作者先填写一组内部字段。操作者可以输入：

- 根域名、组织授权域名；
- CIDR / ASN；
- URL、后台路径、API 入口；
- 直接 IP 或 host:port；
- “先做资产发现”“先看 Web 攻击面”“已确认目标，进入 Host 深测”等自然语言意图。

Cockpit 的职责是把自然语言转换成一个可审查的 `OperatorIntakePlan`：

- `start_phase`：`asset_discovery`、`web_surface_assessment` 或 `host_pentest_direct_review`；
- `engagement_request`：将授权根、风险模式和配额转换成 `ScopePolicySnapshot` 输入；
- `initial_discoveries`：把显式 URL/IP/service 作为 candidate assets；
- `runtime_config`：记录模型角色、Knowledge 默认状态、Skill 加载策略、`direct_http` 联网上下文、上下文缓存与 token 策略；
- `confirmation_cards`：列出用户需要确认的 Scope、模型、Skill、Knowledge、主动探测或 handoff 决策；
- `next_actions`：给 UI/Supervisor 展示下一步，但不自动执行目标侧动作。

当前实现已经从 rule-first planner 过渡到 LLM-first intake route + LangGraph/LangChain framework adapter 的 alpha 形态。确定性逻辑只负责提取候选事实、生成可审查 plan、保持 target-lock 和写审计；入口选择、阶段建议、Skill/Knowledge 使用和后续修复路径要逐步交给 LLM/Supervisor。外部 API 契约保持稳定，避免框架迭代引起 Web UI、CLI 或 external MCP connector 破坏性变化。

该设计解决两个问题：

1. 用户不需要理解内部阶段，也能从一句话进入正确流程。
2. LLM 不会因为“自由对话”绕过状态机；自然语言只生成计划，commit 后仍然进入 candidate asset、Scope approval、Web safe probe、Host handoff 等既有门控。

Agent runtime 当前 alpha 已消费 Intake 计划中的：

- `start_phase_hint`
- `autonomy_mode_override`
- `cache_policy`
- `token_policy`
- `port_hints`
- `knowledge/search/skill defaults`

这样前半段 Web Agent 和后半段 Host Agent 都能保持统一入口、统一上下文和统一审计语义。

当前落地方式：

- `operator_intake.committed` 事件保存完整 `OperatorIntakePlan`，作为 Engagement 的可恢复入口记忆。
- 控制面从 append-only event stream 派生 `OperatorConversationTurn` tail，避免把完整事件原文塞进 LLM 上下文。
- `AgentContextResponse` 携带 `operator_intake`、`conversation_tail` 与 `context_cache`，并在请求没有显式覆盖时应用 intake 默认值。
- Web Asset probe 通过既有 Agent Context summary 获得这些字段；Host Pentest 通过隔离的 `v2-agent-context.json`、system bridge、stable prefix 和 runtime delta 获得同一份摘要。
- `context_cache.invalidation_signals` 会标记 intake 之后发生的资产审批、Web assessment、handoff、Host run 或 Agent action 变化，后续可接入真实 prompt cache、长短期记忆压缩和跨 run 复用评测。

## 13. Agent Runtime：任务、会话、上下文窗口与 worker plan

成熟 Agent 系统不能只依靠一段长 prompt 维持状态。V2 的 Agent Runtime 基础层负责把“当前由谁做、在做什么、上下文保留什么、哪些内容按需读取、下一步由谁接手”结构化。

当前运行时对象：

- `AgentRuntimeSnapshot`：控制面视角的运行时总览，包含当前阶段、当前任务、sessions、tasks、workers、context window、warnings 和 recommended actions。
- `AgentRuntimeContext`：单次 agent context pack 里的模型可见运行时摘要，携带 session id、current task id、worker kind、worker plan、task refs、session refs 和 orchestration policy。
- `AgentRuntimeTask`：可审计任务单元，用于表达 Supervisor、Web workers、Host Pentest、Knowledge、Skill Distiller、Evidence Judge 的当前目标、状态、依赖、资产绑定和下一步。
- `AgentRuntimeSession`：角色级会话边界，用于记录模型 route、预算、事件数、checkpoint refs、evidence refs 和 context fingerprint。
- `AgentRuntimeContextWindow`：上下文压缩窗口，按 `pinned / hot / retrieved / deferred` 管理 prompt 输入。

上下文压缩策略：

```text
pinned    = scope / target / evidence policy，永远保留
hot       = recent events / Web surface / Host run state，限量保留
retrieved = Knowledge / Skills / tool catalog，保留摘要和引用
deferred  = raw evidence / full event log / full tool schema / long chunks，按需读取
```

LLM 看到的是可行动摘要，而不是无限长历史：

- stable prefix 放长期不变的任务边界、scope、工具目录摘要和 runtime policy；
- append-only delta 放当前 phase、recent observations、current task、active worker、context window overflow、deferred loaders；
- 原始输出、完整 schema、长知识片段通过 `resource_read`、`tool_detail`、`knowledge_load` 再取。

多 worker 设计：

- Supervisor：阶段调度、用户中断、预算和 handoff。
- Web Asset workers：Passive Recon、DNS/Ownership、Web Surface、Technology/WAF、Safe Validation。
- Host Pentest：承接 V1/V2 handoff，执行端口/服务/PoC/Command Primitive/L4/L5 proof loop。
- Knowledge / Skill / Evidence Judge：作为共享服务型 worker，不直接拥有攻击工具。

当前实现已经让 Runtime 进入四条链路：

1. Control Plane API：`GET /engagements/{id}/agent-runtime` 与 task create/update API。
2. Host bridge：`runtime_context` 进入 `v2-agent-context.json`、system prompt、stable prefix 与 runtime delta。
3. Framework context assembly：`framework_context_assembly` 进入 Worker dispatch、Web surface worker、Host context file 与 Host stable system context。
4. Web UI：`Agent Runtime Board` 与 Agent Guidance 的 `Runtime graph` 显示任务、会话、worker plan、压缩窗口和 framework assembly 摘要。

后续增强方向：

- 将 event-sourced task/session board 继续升级为真实长任务 worker scheduler，完成后台 daemon、WebSocket 协作、中断恢复和 Kali 实机校准。
- 将 conversation tail 升级为可检索、可标注、可裁剪的一等 memory store。
- 将 Knowledge/Skill retrieval、tool catalog、runtime budget 与真实 LLM prompt cache 合并为统一 token 策略。
- 在 Kali + 真实 LLM + MCP 工具调用下校准 worker 输出 schema、失败归因和工具修复闭环。

## 14. 长任务 Agent Session：中断、继续、分叉与复盘

成熟 Agent 产品必须让用户看到“这个 Agent 会话现在在哪、为什么停、能从哪里继续”。V2 把 session 提升为 Web 控制面一等对象：

- `AgentRuntimeSession` 聚合 root task、同 session tasks、model route、context fingerprint、context window、checkpoint refs、evidence refs、budget 和事件计数。
- `pause` 把可运行任务转为 `waiting_user`，让用户在不中断证据链的情况下暂停长任务。
- `continue` 把 paused/deferred/blocker 任务恢复为 `ready`，交给 worker pool 或人工调度继续执行。
- `fork` 从 root task 创建独立 branch session，用于替代假设、不同 Skill、不同验证策略或 checkpoint 分支，不覆盖原证据。
- Worker Pool 联动只影响调度 desired state，不改变历史 task/event；这样用户可以暂停整个会话，也可以只暂停 worker pool 保留手工操作空间。

session 与 checkpoint/Skill 的关系：

- session：当前任务的运行会话边界。
- checkpoint：同一个 Host/run 的恢复点。
- fork：从当前任务或 checkpoint 派生另一条路径。
- Skill：成功经验跨新任务复用，不依赖原 session。

这条设计让 Web UI 能像 Codex/PentAGI 这类成熟 Agent 产品一样管理多个任务会话，而不是只展示一堆离散 API 调用记录。
## 15. 2026-07-23 工具体系纠偏：内置 Tool Runtime 与外部 MCP Client

V2 不再把本地 Kali 工具默认理解为“内部 MCP Server”。成熟 Agent 产品的默认形态应是：平台内置 function tools 与 native adapters，MCP 作为用户可配置的外部 Server 连接能力。

新的边界如下：

- `tool_search`、`tool_detail`、`resource_read`、`prompt_get`、`tool_call` 是模型可见的 bootstrap function tools。
- Kali shell、文件读写、Web 搜索、Nmap、Nuclei、httpx、Katana、Metasploit、target shell、Knowledge、Skill 等是 NetSec 平台内置/native adapters。
- 所有 native adapters 统一经过 ToolRegistry、ScopeGuard、PolicyEngine、Parser、EvidenceStore、SessionStore 和 proposal pre-flight。
- MCP 保留为 external connector：用户可以配置 stdio/http MCP Server，但其 tool schema 必须经过角色、阶段、风险和可见性审核后才进入模型目录。
- Host Pentest Agent 的正常 V2 路径也迁移到 `native_dynamic` / `native` Tool Runtime；旧 MCP 参数只作为旧配置读取别名。
- `present` legacy 冻结，不作为 V2 工具体系设计依据。

这条纠偏的目标是让 LLM 的工具心智模型更接近 Claude/Codex/PentAGI/Strix 这类成熟 Agent 产品：内置能力稳定、上下文可控、外部扩展可插拔但不失控。

## 16. Host Agent execution envelope 与工具观察闭环

Host Agent 迁移不再把 V1 proof-loop 简单包成黑盒。V2 为 Host LangGraph 子图的每个节点生成 `AgentNodeExecutionEnvelope`，作为真实 LLM tool loop 的执行输入。

一个 Host 节点执行包包含：

- `reasoning_patterns`：该节点适合采用的 Agent 范式，例如 ReAct、plan-and-execute、reflection、Evidence Judge feedback、before/after validation。
- `context_refs`：scope、handoff、target、service/hypothesis/work order/evidence/tool result/Knowledge/Skill refs。
- `resource_read_plan`：对长工具输出只给按需读取意图，例如 `grep` Command Primitive 证据、`tail` 扫描输出、读取 superseded envelope。
- `tool_intents`：可用的 bootstrap function tools、native Kali Tool Runtime adapters、可选 external MCP tools；这是候选工具面，不是固定脚本。
- `expected_outputs`：该节点期望 LLM/worker 产出的结构化 refs，例如 `service_finding_refs`、`hypothesis_refs`、`poc_strategy_refs`、`command_primitive_refs`。
- `evidence_requirements` 与 `success_criteria`：明确“什么才算到达该层级”，防止 banner/attempted 被误升为 RCE 或 Command Primitive。
- `reflection_policy` 与 `judge_policy`：失败时要求归因修复；关键证明节点要求 Evidence Judge 参与。

工具输出处理采用三段式：

```text
Tool raw output / artifact
        ↓
ToolResultEnvelope（摘要、key facts、failure、evidence level、freshness、resource hints）
        ↓
AgentNodeObservationFeedback（本节点观察结论、是否 reflection、是否 judge、repair actions）
```

LLM 默认消费 compact envelope 和反馈，不把长 stdout/stderr 放入主上下文。需要精确原文时，通过 `resource_read(head/tail/range/grep/jsonpath/full)` 获取可审计片段。

当前已落地：

- Host materialized task、Host sidecar、coordinator run、Worker report 和 Web Host 面板均记录 execution envelope 摘要。
- `GET /agent-runtime/tasks/{task_id}/execution-envelope` 可为真实 worker 拉取完整执行包。
- `POST /agent-runtime/tasks/{task_id}/tool-loop:turn` 可记录 LLM 单轮工具调用、ToolResultEnvelope、证据判断、失败归因和修复动作，并可同步更新 task。
- Evidence Judge worker 已消费 ToolResultEnvelope 的 lifecycle/evidence/resource refs，输出 downgrade/refresh/repair 反馈。

后续要接的生产能力：

- Kali worker daemon 根据 execution envelope 调用真实 LLM provider 和 LangChain tools。
- LLM tool calls 通过 `tool_call` 进入 native Tool Runtime，并自动生成 ToolResultEnvelope。
- Host proof-loop 节点从 V1 手写判断逐步迁移为：LLM tool loop → envelope → reflection → Evidence Judge → LangGraph state patch。
