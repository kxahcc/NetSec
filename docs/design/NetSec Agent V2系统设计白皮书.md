# NetSec Agent V2 系统设计白皮书

## 1. 设计目标与设计原则

NetSec Agent V2 是面向授权安全测试的长任务 Agent 平台。核心目标不是把一组扫描命令包装成聊天界面，而是建立一条可规划、可执行、可审核、可恢复、可追溯的测试链路。链路各环节的职责分工如下：

| 环节 | 承担者 | 职责 |
| --- | --- | --- |
| 用户描述目标 | Web 控制台 | 自然语言输入、配置、审核与审计 |
| 理解与规划 | 大模型 | 目标理解、计划、工具选择、观察分析、路径修正 |
| 状态推进 | LangGraph | 持久状态、条件路由、人工中断、Checkpoint/Resume/Fork |
| 实际执行 | Tool Runtime + MCP Connector | 以结构化 Tool 暴露能力并执行 |
| 确定性约束 | Scope / Policy / Human Gate / RoE / Evidence Judge | 不交给模型自由解释的安全边界 |
| 引用体系 | Knowledge / Skills / 通道状态 / 报告 | 统一可追溯，避免无来源结论 |

系统遵循一组相互支撑的设计原则：

| 设计问题 | 选择 | 直接作用 |
| --- | --- | --- |
| 安全测试路径会随观察结果变化 | 使用状态图和条件边，而不是固定命令序列 | 允许修复、回退、分支和跨阶段路由 |
| 模型擅长决策但不适合作为安全边界 | LLM 负责计划，确定性服务负责 Scope、Policy、RoE 与 Evidence | 保留 Agent 自主性，同时让关键约束可验证 |
| 工具输出庞大且生命周期不同 | 使用 ToolResultEnvelope、artifact 与 freshness | 防止旧结果、长输出和无来源结论污染上下文 |
| 长任务会中断并产生替代路径 | 持久化 Mission、Conversation、Checkpoint、通道状态与 Agent 协作图 | 支持恢复、分支和并行子任务血缘重建 |
| 漏洞结论需要逐级证明 | 使用 proof-loop、双通道 Canary、结构化差分与 PoC 契约 | 把工具命中、候选、验证和影响证明分开，模型自述不作为证据 |
| 背景事实、操作方法和执行能力性质不同 | 分离 Knowledge、Skills、原生 Tool 与 MCP | 让上下文可按需组合，而不是一次性全部注入 |
| 工具面会持续扩充 | 以语义化流量 harness、浏览器 harness、自建测试工具与 MCP 分层扩展 | 让 Agent 拥有与成熟安全 Agent 相当的完整工具面 |
| 失败经验应当复用 | 失败归因 → 学习推荐 → skill 蒸馏 → 审核入库 | 跨任务沉淀方法，避免重复踩坑 |

设计重点不是让模型执行更多动作，而是让每个动作都能说明依据、目标、预期证据和失败后的处理方式。系统的能力增量不依赖某一个扫描器或某一种模型，而在于把原本分散的测试环节组织成可持续推进、可独立验证、可长期学习的决策系统。

### 阅读导航

| 你想了解什么 | 阅读章节 |
| --- | --- |
| 系统由哪些部分组成、它们如何连接 | 第 2 章 总体架构 |
| 系统如何分层、一次模型交互前后发生什么 | 第 2 章（2.1 三层模型 / 2.2 一帧生命周期 / 2.3 组件总览） |
| 一次测试从输入到报告的完整路线 | 第 4 章 两阶段测试模型、第 10 章 编排与协作 |
| 通道状态与难度信号如何驱动规划 | 第 5 章 通道级测试状态与难度感知 |
| 漏洞结论凭什么成立、如何防假阳性 | 第 6 章 验证与证据体系 |
| 系统到底有哪些工具、如何执行与治理 | 第 8 章 情报与工具面（含工具总表） |
| RAG 怎么摄取、怎么检索、怎么降级 | 第 14 章 Knowledge、RAG 与知识图谱 |
| Skill 如何被发现、加载、强制注入与沉淀 | 第 15 章 Skills |
| 多角色、子 Agent、并行与看板如何协作 | 第 10 章 编排与协作 |
| 风险、RoE 与人工门禁如何约束动作 | 第 9 章、第 13 章 |
| 长任务如何恢复、分支与备份 | 第 17 章 持久化、恢复与分支 |
| 上下文如何分层、记忆如何存储与重建 | 第 12 章（12.3 / 12.4）、第 17 章 |
| 工具执行的安全边界、沙箱与人工审核 | 第 13 章、第 20 章 |
| 开发层技术栈、部署形态与数据存储 | 第 22 章 开发层架构与部署形态 |
| 登录、用户管理与多租户隔离 | 第 23 章 用户认证与多租户隔离 |

## 2. 总体架构

```mermaid
flowchart LR
    subgraph Operator
        Web[Web 控制台<br/>会话 - 资产 - Host - 报告 - 设置 - 深测看板]
    end
    subgraph ControlPlane[控制面]
        API[FastAPI 端点]
        Store[(事件 - SQL 存储)]
        Graph[LangGraph 状态机<br/>Stage1  -  Stage2 子图]
        Journal[ChannelTestJournal  -  FADE]
        Verify[Canary  -  Evidence Judge  -  PoC 契约]
        Traffic[语义化流量 Repeater - Intruder]
        Browser[浏览器会话  -  SPA 快照]
        Intel[CVE 情报  -  工具注册表  -  MCP]
        Gov[动作治理  -  RoE  -  阶段质量门]
        Learn[学习闭环  -  遥测  -  子 Agent 一致性]
    end
    subgraph Workers[Agent 运行时]
        LLM[LLM Worker]
        Tools[Tool Runtime 原生工具  -  MCP]
        Skills[Skills]
        KB[Knowledge - RAG]
        Sub[子 Agent]
    end
    Web --> API
    API --> Store
    API --> Graph
    Graph --> Workers
    Workers --> API
    LLM --> Tools
    LLM --> Skills
    LLM --> KB
    LLM --> Sub
    Tools --> Traffic
    Tools --> Browser
    Tools --> Verify
    Tools --> Intel
    Traffic --> Journal
    Browser --> Journal
    Intel --> Journal
    Journal --> Learn
    Verify --> Store
    Gov --> API
```

工程实现采用成熟框架承载通用能力：Web 层使用 React 与 Ant Design；API 层使用 FastAPI 与 Pydantic；Agent 层使用 LangGraph、LangChain 与 LiteLLM；持久化使用 SQLAlchemy 与 PostgreSQL/SQLite；Knowledge 层使用 pgvector、OpenSearch、Neo4j、Hugging Face TEI 与文档解析工具；运行环境为 Kali、Docker Compose 与 Ollama。框架不拥有 NetSec 的安全语义：Scope、工具风险、证据等级、报告状态、RoE 和 Skill 发布规则属于第一方产品契约，升级框架时不能改变这些边界。

### 架构分层职责

| 层 | 组成 | 职责 | 关键契约 |
| --- | --- | --- | --- |
| 操作层 | Web 控制台 | 会话、资产、Host、报告、设置、深测看板 | 页面与 API 契约 |
| 接口层 | FastAPI 控制面 | 端点、契约校验、配置、事件、静态资源 | OpenAPI/Pydantic |
| 编排层 | LangGraph 全局图 + Stage2 子图 | 状态机、人工中断、Checkpoint、代际推进 | Graph 状态契约 |
| 执行层 | Agent Worker（LiteLLM + Tool Runtime + MCP） | 模型路由、上下文装配、工具执行 | ToolResultEnvelope |
| 状态层 | 通道状态 / Canary / 流量 / 浏览器 / PoC / 治理 / 遥测 | 外部化持久状态与验证锚点 | JSON/事件投影 |
| 数据层 | PostgreSQL/SQLite + 知识栈 | 权威数据、向量、BM25、图谱、重排 | SQL/投影契约 |

### 2.1 Agent 运行时三层模型（基础层 / 编排层 / 增强层）

说明：本章开头的“架构分层职责”描述系统部署拓扑（操作层 → 数据层）；本节的三层模型描述 Agent 运行时的认知与执行结构，两者是不同视角，共同构成总体架构。

从 Agent 工程实现的角度，系统把运行时划分为三层：基础层（L0）、编排层（L1）与增强层（L2）。层与层之间只通过明确的契约交互：增强层把方法与外部能力交给上下文；编排层决定何时、以什么顺序调用模型与工具；基础层保证每一次模型调用前后的事件、状态、预算与可观测性完整。LLM Provider 位于三层之下，作为被统一路由的外部依赖。

```mermaid
flowchart TB
    subgraph L2[增强层 L2]
        SK[Skills 目录/按需加载]
        MCP[外部 MCP 桥]
        RAG[RAG/知识图谱]
        SUB[子 Agent/多角色]
        SPEC[专项工具域 CVE/Interaction/Browser/PoC/治理]
    end
    subgraph L1[编排层 L1]
        LOOP[微循环: Worker ReAct Loop]
        GRAPH[宏循环: LangGraph 状态机]
        COORD[有界编排者 Agent: 计划/换路/汇总]
        SCHED[调度/认领/租约/Worker Pool]
        GATE[人工门/中断/恢复]
    end
    subgraph L0[基础层 L0]
        CTX[上下文组装]
        MEM[记忆]
        TOOL[工具调用 前/中/后]
        CMP[压缩/预算]
    end
    LLM[LLM Provider]
    L0 --> LLM
    LLM --> L0
    L1 --> L0
    L2 --> L0
```

| 层 | 组件 | 本白皮书详述章节 |
| --- | --- | --- |
| 基础层 L0 | 上下文管理、记忆、工具调用、压缩与预算、提示词体系、推理与规划、护栏与沙箱、可观测性与成本、错误处理与恢复、LLM Provider 与模型路由、配置与密钥、数据持久化、控制面安全 | 第 6 / 9 / 12 / 13 / 17 / 19 / 20 章 |
| 编排层 L1 | Worker ReAct 微循环、LangGraph 宏循环、调度与租约、人工门与中断、Hooks、定时任务、部署拓扑、编排模式 | 第 10 / 13 章 |
| 增强层 L2 | Skills、MCP、RAG 与知识图谱、子 Agent 与多角色、专项工具域、Playbook、评估与回归、通知与告警、项目级持久记忆 | 第 5 / 7 / 8 / 11 / 14 / 15 / 16 章 |

### 2.2 一帧完整生命周期

一次任务最终被拆成若干“帧”：从 LangGraph 物化一个节点，到该节点的 Agent Worker 完成一轮或多轮模型-工具交互并提交终态，再到 daemon 推进图进入下一批节点。下图与下表描述一帧内系统在每次模型调用前后执行的完整动作，是理解系统行为与排障的统一基线。

```mermaid
sequenceDiagram
    participant W as Worker
    participant LG as LangGraph
    participant LLM as 模型
    participant T as 工具运行时
    participant E as 证据库
    participant EJ as Evidence Judge
    participant R as 报告
    LG->>W: 释放节点任务（一次一个）
    W->>W: 上下文装配（工具目录稳定前缀 + 记忆 + 契约）
    W->>LLM: 调用模型（工具 schema 完整且唯一）
    LLM-->>W: 工具调用或最终响应
    W->>T: 执行工具（策略门/沙箱/证据封装）
    T-->>W: ToolResultEnvelope（观察、证据、资源提示）
    W->>E: 持久化证据与观察
    W->>LLM: 下一轮（前缀缓存命中）
    LLM-->>W: 结构化最终响应
    W->>W: 契约校验（缺失字段自动纠正重试，上限 3 次）
    W->>LG: 提交节点观察
    LG->>LG: 推进后继节点（连续 advance）
    LG->>EJ: Evidence Judge 评审（聚焦证据子集）
    LG->>R: 报告 Recovery 收拢证据并触发 Report Writer（results/audit 双族草稿）
    R-->>W: 审核、提交、定稿
```

| 阶段 | 系统动作 | 关键约束 |
| --- | --- | --- |
| 图推进/物化 | daemon 或 operator 触发 graph:run；把节点意图物化为真实 r untime task（ready/waiting_user），按 dedupe_key 幂等 | 节点上限；人工门节点不物化为 ready |
| 调度认领 | pool 策略 → reap → 快照过滤 → 签发 lease → task_leased 事件 | TTL、owner、并行上限；策略不可读时 fail-closed 跳过整个 engagement |
| 上下文组装 | 控制面拼 scope/资产/事件/角色/知识/技能/工具目录；worker 取 compact envelope | 单飞锁、TTL；分面预算 |
| 模型路由 | 按角色 profile 取模型；主/fallback/replay/dry-run | 超时上限 |
| 提示词与工具目录 | system+user JSON 契约；稳定前缀 + 阶段可见工具 schema | 核心工具强制保留、schema 发送前校验 |
| 发送前预检 | steering → token 估算 → 心跳 → queued/started | 每次调用 token 预算 |
| 模型调用 | chat_stream，周期性中断/暂停/墙钟检查，流式推送 | 墙钟上限 |
| 结果归一 | chunk → tool_calls/message/usage/route；completed 事件 | — |
| 后置校验 | 超预算 → 跳过工具批并暂停任务（系统级 budget_pause，不属于模型收尾状态）；steering 再检查 | token 预算 |
| 工具批处理 | 解析 → 指纹去重 → 读取预算 → 门禁 → 策略 → 执行 → envelope → 事件 → 反射 | 只读并行、写串行、失败抑制 |
| 契约解析 | 最终 JSON 缺失 → 自动重试（≤3 次，原因注入下一次上下文）→ 仍失败则 blocked（等人工）或 failed（带原因）；模型不得以 deferred 收尾 | 重试上限 |
| 提交一轮 | tool-loop:turn：交换/证据/canary/journal/遥测/worker report/释放 lease | 幂等 turn_id、lease 校验 |
| 图推进 | 终态 → host/global graph:run → 下一批 ready | 一代全终态才推进 |

### 2.3 组件逐项总览

#### 基础层 L0

| 组件 | 成熟基准要点 | 本系统实现 |
| --- | --- | --- |
| 上下文管理 | 分层上下文、预算分面、稳定前缀缓存、子任务隔离 | compact envelope + 上下文计划（query_focus / retrieval lanes / tool_preflight / llm_contract）；固定公共工具稳定前缀；子 Agent 继承结构化 parent_context（任务书 / Scope / 父级已知 / 不要重复 / 结果去向 / 必要引用） |
| 记忆 | 感知 / 短期 / 长期 / 实体 / 程序性五类记忆 | ToolResultEnvelope（感知）；claim 内消息序列（短期）；conversation_memory 事件型 + channel_journal（长期事件）；Knowledge 向量检索（长期语义）；资产图 / 知识图谱 / test_identities（实体）；Skills 与经验蒸馏（程序性）；阶段结束 LLM 沉淀语义记忆、运行期实体自动建档、经验语义向量召回、记忆运维（merge/delete/correct） |
| 工具调用 | schema 完整、观察协议、失败反射、只读并行、权限门控 | 解析 → 指纹去重 → 读取预算 → 门禁 → 策略 → 执行 → envelope → 事件 → 反射的完整链路；`tool_search / tool_detail` 发现长尾工具；工具结果链式压缩；认领级墙钟预算与后台任务系统级取消；结构化文件编辑原语 `file_edit_patch` |
| 压缩与预算 | 接近窗口自动压缩、保留最近 N 轮 | 跨 claim 不携带历史消息，按事件记忆 + envelope + checkpoint 重建；降级链（超预算 → 先压缩，仍不足则系统级暂停并等待人工提额/继续）；ASCII token 估算误差 <15% |
| 提示词体系 | 指令分层、防注入、稳定前缀 | system+user JSON 契约；显式指令层级与提示注入检测；强制指令段字节稳定前置 |
| 推理与规划 | 计划-执行分离、偏差自动 replan | Plan-then-Execute；计划账本；偏差记录自动 replan；停滞检测 |
| 护栏与沙箱 | 读/写分离、破坏性门控、OS 级兜底 | Scope / RoE / PolicyEngine / 人工门；破坏性指数 0–4；Docker 沙箱包装模型写代码的 shell 原语（local_shell_command / target_shell_command / python_probe_runner）；kali_bash_exec 保留为宿主机持久 Kali shell（工具链依赖宿主机），以 Scope/RoE/Policy、有界超时、后台任务管理与全量审计兜底，需要 OS 级隔离时关闭 Docker 沙箱模式并使用 local/target shell |
| 可观测性与成本 | span 树、成本归因、缓存统计 | 端到端 span（run/execution/turn/tool）；工具 / 节点成本归因；缓存命中统计（无测量显示占位符）；KPI + 图表看板 |
| 错误处理与恢复 | 有界重试、失败归因、防风暴 | 输出契约自动重试 ≤3、知识/证据缺口重试 ≤2、预算耗尽暴露 ready_for_retry；连续失败自动降级；控制面 HTTP 重试退避；daemon 以非终态后代阻塞新重试，单节点至多一个后继 |
| LLM Provider 与路由 | 统一路由、能力探测、健康降权 | LiteLLM 统一后端；角色路由 + 按节点/任务动态选模型；provider 能力探测与文本工具协议；健康 / 延迟驱动降权；本地 OpenAI 兼容端点自动发现；主 / fallback / replay / dry-run |
| 配置与密钥 | 默认值 / 运行时配置 / 密钥分离 | 仓库只读默认值 + runtime/config + runtime/secrets 加密存储（0600、轮换审计）；配置变更自动快照与回滚 |
| 数据持久化 | 权威库 + 可重建投影 | PostgreSQL/SQLite 权威事件；pgvector / OpenSearch / Neo4j 投影可重建；保留策略与自动清理（默认 dry-run） |
| 控制面安全 | 认证、CSRF、分级授权 | 非 loopback 绑定强制认证（fail-closed）；viewer 只读 / admin 治理分级；密钥不进入模型上下文 |

#### 编排层 L1

| 组件 | 成熟基准要点 | 本系统实现 |
| --- | --- | --- |
| 微循环（Worker Harness） | 模型-工具-观察循环，每轮边界检查 | 一帧生命周期 FRAME.3–FRAME.11；墙钟 / 预算 / 暂停边界；工具批并行；契约自动重试 |
| 宏循环（Graph 状态机） | 持久状态、条件路由、checkpoint | LangGraph 全局图（Stage 1 / Stage 2）+ host 子图；代际推进；Checkpoint / Resume / Fork |
| 调度与租约 | 认领原子性、TTL、心跳、worker 池 | claim/lease 幂等；TTL / 心跳校准；pool 默认启用；策略 fail-closed；并行上限 |
| 人工门与中断 | 一次性、可恢复、可审计 | Action Request 绑定目标 / 工具 / 风险 / 后续节点；门超时降级并释放等待任务；pause 通过进程内信号在安全边界真实中断 |
| Hooks | 可配置扩展点 | 治理面板 CRUD；before/after tool、pause、resume 等派发审计 |
| 定时任务 | 计划任务、幂等触发 | rescan 实际创建 passive_recon、report 写报告请求；治理面板管理 + 立即检查 |
| 部署拓扑 | 嵌入式 / 外部 worker 可选 | 嵌入式 Worker 默认；外部 worker 注册 / 发现 / leader |
| 编排模式 | Supervisor、Evaluator-Optimizer、Parallel Join | 确定性三层骨架 + 有界编排者：Stage 1 由 Supervisor 做阶段调度与汇总，Stage 2 每个 Host Run 由持久 Run Agent 串行推进，Evidence Judge 独立裁判；Evidence Judge / 停滞检测 / EvalReport 构成 evaluator-optimizer 回路驱动图路由；并行工具批与子 Agent 结果显式 join（证据验收） |

#### 增强层 L2

| 组件 | 成熟基准要点 | 本系统实现 |
| --- | --- | --- |
| Skills | 元数据索引、按需加载、程序性记忆 | 目录 index.json 全量元数据；skill_search / skill_load / skill_unload / skill_chain；系统强制注入（waf_blocked → waf-challenge-bypass 等）；经验蒸馏 → 审核 → 发布；使用反馈与旧引用提示 |
| MCP | 服务器级接入、密钥隔离、离线替代 | 只读 probe → 目录原子刷新 → 用户审核 → 服务器级启用；密钥白名单；离线时上下文提示原生替代 |
| RAG 与知识图谱 | 多通道检索、重排、可失效投影 | BM25 + 向量 + 元数据 + 图谱；RRF 融合 + TEI 重排；摄取/投影幂等；运行期实体自动建档（候选审核门） |
| 子 Agent 与多角色 | 继承授权、消息中断、并行、一致性 | agent_spawn / send_message / wait / finish / stop；专家 Profile（角色、工具集、轮次、完成契约 result_schema、独立预算）；每个子 Agent 独立证据命名空间 + 结构化 parent_context；agent_finish 契约校验与证据命名空间校验；父级验收账本 agent_child_evidence_refs + evidence_accepted 审计事件；预算耗尽 / watchdog → failed + 结构化失败报告；悬空 / 饿死 / 未知收件人一致性检查 |
| 专项工具域 | 覆盖 Web / Host / PoC / OOB 全链路 | 语义化流量 harness、浏览器 / SPA、CVE、Interaction OOB、PoC 沙箱、代理修改重放、测试身份、攻击链 |
| Playbook | 可复用工作流模板 | 一等 Playbook 库；成功率统计；运行面板 |
| 评估与回归 | 基准、阈值、图路由 | EvalReport 统一评估契约；评估预算；评估结果驱动图路由；靶场回归集（期望发现 + 预算判定） |
| 通知与告警 | 即时派发、默认规则、多渠道 | worker-report / action_request.created 即时派发；默认规则（门等待 / 失败 / 预算超限）；SSE + Outbox + 桌面通知 |
| 项目级持久记忆 | 跨会话项目档案 | 项目记忆注入 + Web 编辑；与任务事件 / 知识分离 |

## 3. 产品对象模型

系统把用户操作对象和内部执行对象分开，避免把 worker task、graph node 和用户任务混在同一个列表中。

| 对象 | 作用 | 用户是否直接管理 |
| --- | --- | --- |
| Engagement | 一次授权项目，保存 Scope、RoE、配额、资产、任务和产出 | 是 |
| Mission | 用户可识别的 Stage 1 或 Host 任务 | 是 |
| Conversation | 一个 Mission 的交互分支，可存在主会话和 Fork | 是 |
| ScopePolicySnapshot | 经用户确认的不可变目标边界 | 审核时查看 |
| RulesOfEngagement | 真实目标的持久授权（范围、方法、破坏上限、许可） | 是 |
| Graph Run | LangGraph 的持久执行实例 | 高级详情 |
| Runtime Task | Agent Worker 领取的节点工作项 | 高级详情 |
| Asset / Service | Stage 1 发现并经过来源追踪的候选对象 | 是 |
| PentestHandoff | 从批准资产创建 Host Mission 的版本化交接包 | 是 |
| Host Run | 单个 Host Mission 的隔离 proof-loop | 是 |
| Attack Chain | 跨主机攻击链的有序执行对象（步骤、证据继承、回滚） | 是 |
| Channel Entry | 通道级测试状态（尝试历史、归因、证据、结论、难度） | 查看 |
| Action Request | Scope、Host 启动、高风险操作、恢复或发布 Gate | 是 |
| Evidence Reference | 指向目标观察、工具产物和判定依据的引用 | 是 |
| Report Revision | 实时摘要、草稿、审核中、最终或被替代版本 | 是 |
| Skill Package | 技能插件或已发布测试经验 | 是 |

一个 Engagement 可以包含多个 Mission。一个 Mission 可以包含主 Conversation 和多个 Fork Conversation。每个 Host Handoff 创建独立 Host Mission 和 Host Run，不能把多个目标混入同一个证据命名空间。

## 4. 两阶段测试模型

两阶段划分来自安全测试中两个性质不同的问题，二者不是简单的前后页面，而是两个证据与风险边界：

| 维度 | Stage 1 资产攻击面识别 | Stage 2 主机深测 |
| --- | --- | --- |
| 核心问题 | 哪些对象属于授权范围、关系如何、哪些入口值得继续 | 明确目标上的假设能否被现场证据证明 |
| 证据级别 | 观测级（candidate、覆盖、关联簇、攻击路径） | proof-loop（L1'–L5、Command Primitive） |
| 风险边界 | 不投递载荷、不主动验证 | 高风险动作经人工门 + RoE + 破坏性指数 |
| 交接 | 通过版本化 PentestHandoff 交换已批准目标、服务观察、候选假设、Knowledge citation、Skill refs 与 Evidence refs | 独立 Host Run 证据命名空间 |

如果把两阶段放进一个连续扫描循环，候选域名、共享基础设施和第三方服务容易被误当成可主动验证目标，多个 Host 的证据也容易混在一起。

### 4.1 Stage 1：资产攻击面识别

Stage 1 接受域名、URL、CIDR、ASN、IP 或 Web/API 入口，负责：解析用户意图并规范化目标；建立 Scope 候选和配额约束；执行被动发现、DNS、证书、ASN 和公开信息收集；判断 CDN、WAF、共享基础设施、第三方 SaaS 和归属边界；对用户批准的资产执行完整 Web/API 攻击面评估；形成候选发现（含可交接的攻击通道）、资产关系、来源和置信度；为用户选择 Host 目标准备 Handoff。

发现结果默认是 candidate，不会因为被发现就自动进入主动扫描范围。默认部署会在 intake 确认 Scope 后自动批准范围内候选并拒绝范围外候选；`auto_approve_candidates=false` 时改为逐个人工审批。主动动作必须绑定已确认的 ScopePolicySnapshot。

Stage 1 由一组明确职责的 Agent Worker 串联，每个 Worker 输出结构化契约并由 Evidence Judge 校准：`passive_recon`（子域与资产被动发现）、`dns_ownership`（DNS/证书/ASN 归属与边界分析）、`asset_review`（按 Scope 确认候选资产，默认自动批准）、`web_surface`（Web/API 攻击面评估与候选通道）、`technology_waf`（WAF/CDN/技术栈识别）、`safe_validation`（低影响验证）、`evidence_judge`（证据校准）、`stage1_summary`（覆盖、缺口与交接总结）。

Stage 1 按代推进，而不是一次图运行跑完所有节点：LangGraph 在一个节点把该代 Runtime Task 物化后即停在 `wait_for_workers`，直到这一代全部 worker 进入终态；服务节点失败时状态机停留在原节点等待重试。默认顺序为 `web_asset_discovery → 代际等待 → web_surface_assessment → 代际等待 → stage1_summary（attack_correlator 异步增强）→ target_selection`。

```mermaid
flowchart LR
    Input[授权目标] --> Intake[operator_intake 规划]
    Intake --> Scope[scope_confirmation 人工确认]
    Scope --> Gen1[发现代<br/>passive_recon  -  dns_ownership]
    Gen1 --> Wait1[代际等待]
    Wait1 --> Gen2[评估代<br/>web_surface  -  technology_waf<br/> -  knowledge_retriever  -  skill_loader<br/> -  safe_validation]
    Gen2 --> Wait2[代际等待]
    Wait2 --> Summary[stage1_summary<br/>覆盖摘要  -  攻击路径]
    Summary --> Correlator[attack_correlator 异步增强]
    Summary --> Select[target_selection Host 目标选择]
    Select --> Handoff[PentestHandoff 交接]
```

`web_surface` 的输出契约要求模型系统性覆盖以下清单，并在 `coverage` 中逐项标记 observed / not_found / not_applicable / blocked，避免“探测了但没有覆盖结论”：

| 清单项 | 覆盖内容 |
| --- | --- |
| 服务识别 | 端口到 HTTP/TLS 服务、证书、重定向、虚拟主机 |
| 技术指纹 | 服务器、框架、语言、前端框架，以及 WAF/CDN 边界 |
| 内容发现 | robots.txt、sitemap、常见路径、备份/源码文件、管理入口、登录入口、API 端点与 API 规范 |
| 认证与上传面 | 登录/管理界面、上传端点及其行为 |
| 安全配置 | HSTS/CSP/X-Frame-Options/X-Content-Type-Options、CORS、TLS 观测 |
| 错误行为 | 堆栈、框架默认页、详细错误信息等泄露信号 |
| 注入通道假设 | SQLi、XSS、命令注入、SSTI、路径遍历、XXE、SSRF、开放重定向、文件上传，每项记录 `channel_type / url / param / method` |
| 已知漏洞候选 | 组件版本 → CVE 候选（`cve_lookup`）、子域接管候选（悬空 CNAME） |

资产测绘不是“把域名列出来”就结束。Stage 1 会继续产出四层分析产物：资产覆盖状态（uncovered/probing/live/waf_blocked/no_response/assessed）；关联簇（同 IP、同技术栈、WAF 前置、暴露面）；逐通道验证计划（每个候选发现映射到明确 Stage 2 验证序列：工具 + 门禁 + 命令模板）；LLM 攻击路径假设（链路、依据、优先级、置信度、验证序列）。这些分析产物与资产图同步到 Neo4j，使“资产 → 服务 → 发现 → 路径 → 知识实体”成为可查询的跨域图。

Stage 1 在 safe_mode 下是观测级：不投递载荷、不执行 sqlmap/nuclei 验证、不尝试认证绕过。`candidate_findings` 是带证据引用的假设，不因“被发现”而升级为已验证漏洞。

### 4.2 Stage 2：Host 深测（双入口、分支汇合）

Stage 2 不再只有“从 IP 扫端口”一条路线。批准目标进入 Host 阶段时按入口分两支，最终在服务器侧汇合：直接 Host 入口（显式 IP / IP:port / 服务资产）从 `l1_service_recheck` 进入端口/服务主线；Web 入口（URL 即 host+port 的 Web/API 资产）先走 Web 攻击通道主线（通道评审 → 存在性验证 → 访问/注入验证），验证出可利用通道后再汇入服务器侧主线（PoC → L4 → L5 → 内网/横向）。

入口路径由 Agent 依据资产形态自动判定：URL/域名/Web 资产优先走 Web 攻击通道主线，纯 IP/服务资产直接走 Host 端口主线；Web 分支证据不足时由证据评审把该 run 回落到 L1 端口回扫兜底（同一 run 内串行切换，不强行并行）。本机靶场这类“IP 索引的网页服务”（如 `http://192.168.x.x:port`）同样按 URL 资产判定，自动先走 Web 分支，其端口面仍由 Host 分支复核。

```mermaid
stateDiagram-v2
    [*] --> host_context_bootstrap
    host_context_bootstrap --> web_attack_channel_review: 有 Web 通道
    host_context_bootstrap --> l1_service_recheck: 纯 IP/服务
    web_attack_channel_review --> web_existence_validation: 通道已绑定 work order
    web_attack_channel_review --> l1_service_recheck: 无 Web 通道
    web_existence_validation --> web_access_validation: 存在性证据通过
    web_existence_validation --> host_evidence_judge: 通道不可达/否定
    web_access_validation --> poc_strategy_selection: 访问/注入证据通过
    web_access_validation --> host_evidence_judge: 证据不足
    l1_service_recheck --> l2_hypothesis_generation
    l2_hypothesis_generation --> l3_safe_validation: 有假设
    l2_hypothesis_generation --> host_report_recovery: 无假设
    l3_safe_validation --> poc_strategy_selection: 候选成立
    l3_safe_validation --> host_evidence_judge: 证据不足
    poc_strategy_selection --> host_high_risk_gate
    host_high_risk_gate --> command_primitive_verification: 批准
    host_high_risk_gate --> host_report_recovery: 拒绝/停止
    command_primitive_verification --> l4_control_validation
    command_primitive_verification --> host_evidence_judge
    l4_control_validation --> l5_impact_validation
    l4_control_validation --> host_evidence_judge
    l5_impact_validation --> host_evidence_judge
    host_evidence_judge --> web_attack_channel_review: 需补通道
    host_evidence_judge --> web_existence_validation: 重验存在性
    host_evidence_judge --> web_access_validation: 重验访问
    host_evidence_judge --> l1_service_recheck: 重扫服务
    host_evidence_judge --> l2_hypothesis_generation: 新假设
    host_evidence_judge --> l3_safe_validation: 重验候选
    host_evidence_judge --> poc_strategy_selection: 重选 PoC
    host_evidence_judge --> command_primitive_verification
    host_evidence_judge --> l4_control_validation
    host_evidence_judge --> l5_impact_validation
    host_evidence_judge --> host_repair_reflection: 需要修复
    host_evidence_judge --> host_checkpoint_resume: 恢复/分支
    host_evidence_judge --> host_report_recovery: 完成
    host_repair_reflection --> web_attack_channel_review
    host_repair_reflection --> web_existence_validation
    host_repair_reflection --> web_access_validation
    host_repair_reflection --> l1_service_recheck
    host_repair_reflection --> l2_hypothesis_generation
    host_repair_reflection --> l3_safe_validation
    host_repair_reflection --> poc_strategy_selection
    host_repair_reflection --> host_checkpoint_resume
    host_repair_reflection --> host_report_recovery
    host_checkpoint_resume --> host_context_bootstrap: 恢复执行
    host_checkpoint_resume --> host_report_recovery: 停止
    host_report_recovery --> [*]
```

| 层级 | 设计含义 | 阶段产出 |
| --- | --- | --- |
| L1' `web_attack_channel_review` | 把 Stage 1 交接的每个攻击通道物化为验证工作单 | 工作单清单；无通道则回退服务主线 |
| L2' `web_existence_validation` | 验证通道“存在”：可达、响应差异、nuclei-safe/ffuf 命中 | 存在性证据与请求对响应差 |
| L3' `web_access_validation` | 越权/敏感数据/注入/认证逻辑验证 | 候选漏洞证据；证据不足降级 |
| L1 | 复核目标可达性、端口、协议和真实服务 | 服务观察 |
| L2 | 基于服务观察、Knowledge 和 Skill 建立可证伪的假设 | 假设清单 + TTP/工作单 |
| L3 | 低影响方式验证漏洞条件 | 候选/已证条件，保留失败与反证 |
| PoC Strategy | 成熟工具、Metasploit、脚本与自定义探针间选择，绑定 PoC 契约 | 策略与预期证据判据 |
| Command Primitive | 证明目标侧命令、会话、回读或回调能力 | 命令/回调证据 |
| L4 | 证明稳定控制和目标侧反馈 | 控制证据 |
| L5 | 授权范围内验证有界影响并记录前后状态 | 影响证据 |

`web_attack_channel_review` 的输出契约要求每个交接通道必须有一个对应验证工作单（指定工具与所需模式），缺少任一通道即视为契约失败并自动重试。由于 sqlmap/nuclei/Burp 主动验证被 safe_mode 门禁挡住，Host Start 门禁会在“存在未验证交接通道且运行模式为 safe_mode”时显示风险模式警告，让“先摸面、再切模式、后验证”成为显式流程。

#### 跨目标攻击链

当一条攻击路径涉及多个已批准目标时，系统把这些目标组成有序攻击链：顺序门禁（第 N 步不会在第 N-1 步终结前启动）；证据继承（后一步自动合并前序步骤的证据引用）；产物传递（前序步骤可发布结构化链产物，`value_ref` 只存引用不存明文）；自动推进与手动 `advance`/`publish-artifact` 接口；失败/阻塞步骤暂停整条链，并可回滚到上一步修复后重试。这使“同 IP 集群内跳转、共享凭据复用、经代理/webshell 的横向验证”成为受控的执行编排。

## 5. 通道级测试状态与难度感知（ChannelTestJournal / FADE）

长周期测试的可靠性不取决于模型上下文能装多少，而取决于状态能否在模型上下文之外稳定持久化：事件回放昂贵，模型记忆不可靠，Agent 必须能随时回答“这个通道试过什么、卡在哪、证据是什么、下一步做什么”。为此，系统把通道级测试状态设计为一等持久对象。

每个攻击通道（Stage 1 交接的 URL/finding，或 Host 服务）在 `channel_journal` 中拥有一份持久条目：通道身份（channel_id、类型、目标、finding_id、归属 engagement）；尝试历史（每次工具执行投影为一条 attempt：工具、状态、失败分类、envelope、证据引用、耗时）；结论状态（verdict：confirmed/refuted/unresolved，以及 next_action）；失败归因（`failure_modes` 聚类与 `dominant_failure_mode`）；相关性分组（`correlation_group`，同 host/WAF/登录边界共享状态）；难度信号（FADE 四维评估）。

投影是幂等的：同一 tool-loop turn 重放不会产生重复 attempt；终态轮次的 `channel_verdicts` 自动更新 verdict、证据引用与 next_action。每次 replay/intruder/browser 执行也会按 URL 自动投影为通道 attempt，使“流量 → 通道状态 → 难度信号”闭环。Worker 每一轮通过提示词获得紧凑摘要（shared blockers、优先级通道、难度、推荐 Skill），不把完整历史塞进上下文。

FADE（Failure-Attribution Difficulty Engine）在任务难度评估的四维信号（水平线估计、证据置信、上下文负载、历史成功率）之上增加两类信息：失败归因（不只说“难”，还说“卡在 waf_blocked / auth_required / timeout / 404”等具体 blocker，planner 据此换工具、换方法或升级通道）与相关性感知（同一 correlation group 的通道共享 blocker 状态，系统级 `shared_blockers` 汇总告诉 planner“这个 WAF 挑战覆盖了 30 个通道，先解决一次挑战”）。通道优先级由 `value_score`（证据置信 × 成功史 + 探索红利 − 已耗成本）显式排序，形成探索/利用平衡的调度队列。

### FADE 信号定义

| 信号 | 计算口径 | 用途 |
| --- | --- | --- |
| 水平线估计 `horizon_remaining` | 1 − 尝试次数/通道预算 | 还有多少余地，避免在死路上耗尽预算 |
| 证据置信 `evidence_confidence` | 由证据引用数量映射到 0–1 | 是否足够从侦察切换到验证/利用 |
| 上下文负载 `context_load` | 已用轮次（含投影 attempt）/上下文窗口 | 是否接近上下文耗尽，需压缩或换路 |
| 历史成功率 `historical_success` | 已完成尝试/失败尝试，结合 verdict | 该通道或同类通道过往表现 |
| 可解性 `tractability` | 四维综合 | high/medium/low/intractable，驱动剪枝 |
| 主导失败模式 `dominant_failure_mode` | 尝试失败分类聚类 | 告诉 planner 卡在哪个 blocker、换什么方法 |
| 相关性分组 `correlation_group` | 目标 host/WAF/登录边界 | 共享 blocker 一次解决、处处复用 |
| 价值分数 `value_score` | 证据置信 × 成功史 + 探索红利 − 已耗成本 | 跨通道排序，探索/利用平衡 |

通道状态的产生与消费路线：每次工具执行（LLM 轮次或 replay/intruder/browser）幂等投影为 attempt → 终态 `channel_verdicts` 更新 verdict/next_action → FADE 重算难度 → Worker 每轮提示词携带紧凑摘要（shared blockers、优先级通道、难度、推荐 Skill）→ Planner 据此决定继续/换工具/升级/放弃。

## 6. 验证与证据体系

验证体系的设计目标是让结论独立于模型自述。系统把“验证锚点”从模型描述迁移到可独立确认的信号上，形成三层机制。

```mermaid
flowchart LR
    Probe[Replay - Intruder - 浏览器 - 工具] --> Exchange[语义化流量]
    Exchange --> Journal[ChannelTestJournal]
    Journal --> FADE[FADE 难度 - 归因]
    FADE --> Planner[Planner 决策]
    Planner --> Probe
    Journal --> PoC[PoC 契约]
    PoC --> Judge[Evidence Judge]
    Canary[Canary 双通道] --> Judge
    Diff[结构化差分 - artifact 复核] --> Judge
    Judge --> Verdict{已确认}
    Verdict --> Journal[回退重验]
    Verdict --> Report[证据升级 - 报告]
```

### 6.1 Evidence Judge 与独立复核

Evidence Judge 是测试编排的反馈部件，在执行过程中判断当前观察是否支持假设、是否需要降级、刷新或补充验证。证据判定顺序为 `planned → attempted → observed → candidate → validated → command primitive → L4 → L5`。

accepted 判定在写入事件账本前必须通过确定性独立复核：每条 accepted 判定引用的 EvidenceReference 必须通过 artifact 独立复核（sha256 + 可读性，路径限 `artifacts/` 与 `tmp/`）；判定引用 canary 时，注册表状态必须是 confirmed；可选 baseline/candidate artifact 对必须产生结构化差分（状态码、长度、响应头增删改、正文相似度、标记出现变化），无差异即降级。任何失败自动降级为 `needs_evidence` 并记录明确原因。 Evidence Judge 单次判定输入限定为最多 12 个聚焦证据引用，避免输入过多导致模型无法在单次响应内逐项判定；判定失败的重试由 daemon 保证至多一个后继（任何非终态后代都会阻止创建新重试），防止失败节点反复产生重试风暴。banner、版本匹配、公开 CVE、Knowledge citation、工具退出码为零和模型自述都不能独立证明漏洞成立。

### 证据等级路线

| 等级 | 含义 | 典型观测 | 谁有权升级 |
| --- | --- | --- | --- |
| planned | 计划调用，尚未执行 | 工具选择与 Gate | 系统 |
| attempted | 工具已执行但无有效观测 | 退出码、超时、错误 | 系统 |
| observed | 有目标绑定观测但无判定 | 响应、回调、artifact | 系统 |
| candidate | 可能成立的假设 | banner、CVE 匹配、单通道 canary seen | 工具 + Judge |
| validated | 判据命中 | canary confirmed / 差分命中 / PoC 判据满足 | 独立复核 + Judge |
| command primitive | 目标侧命令/会话/回读/回调能力 | 会话回读、回调 | Judge |
| L4 | 稳定控制与 before/after 反馈 | 控制通道证据 | Judge |
| L5 | 授权范围内的有界影响 | 前后状态对比 | Judge + 人工门 |

升级只允许沿路线单向推进，降级可跨级；任何等级都要求绑定批准目标与可读 artifact。

### 6.2 双通道 Canary

Canary 是 Agent 嵌入授权目标的唯一不可预测值（参数、请求头、Cookie、文件、存储或 OOB 回调）。判定规则：`active`（已生成未观察到）→ `seen`（单一通道观察到，仅作强候选）→ `confirmed`（≥2 个独立通道观察到，或通过 OOB 交互回调观察到，OOB 天然独立）→ `expired/revoked`（不再参与判定）。Canary 生命周期由持久存储管理并写入审计事件；过期/撤销的 canary 不能验证任何 finding。

### 6.3 PoC 契约

每个证据升级绑定可重跑 PoC 契约：声明输入（目标、参数、凭据引用）与成功判据（canary 回显 / 状态码 / 正则 / 长度 / OOB）。验证路径对真实响应数据逐判据检查，只有判据命中才把 PoC 升级为 validated；模型自述“看起来成功”不构成证据。PoC 脚本版本化可重跑，失败原因自动归因（traceback/语法/依赖/超时）。

### 6.4 出网回调验证（OOB Interaction）

盲注、SSRF、盲 XSS、XXE 外带、命令注入出网和 JNDI 类漏洞这类“看不到响应”的验证，需要 Collaborator 式回调服务。控制面内置通用 OOB 回调服务，随控制面进程启停，提供三种协议：

| 协议 | 默认端口 | 适用漏洞类 |
| --- | --- | --- |
| HTTP | 19090 | SSRF、XXE 外带、盲 XSS、命令注入出网、DNS rebinding 等 |
| LDAP | 1389 | JNDI 注入（Log4Shell、Fastjson、WebLogic JNDI、Solr 等） |
| DNS（可选） | 53 | 仅做 DNS 解析回连的目标（需授权域名 + NS 委托） |

`interaction_start` 按协议返回 `callback_url`（HTTP）、`ldap_callback_url`（LDAP）与可选的 DNS 回调域；Agent 按漏洞类自主选择协议构造 payload（JNDI 注入用 `ldap://<host>:<port>/<token>`），目标触发后监听器按 method/path/query/来源 IP/请求体摘要记录，`interaction_poll` 以 token 精确匹配取回回调作为证据。监听器有界（token 与记录数量上限、请求体截断、不落盘敏感内容）。跨主机靶场（目标在其它宿主机/容器）通过部署参数把监听绑定到可路由地址并声明公共 URL（见部署指南 OOB 回调服务章节）。

### 6.5 报告：三级对象与报告生成 Agent

报告对象按产品层级分为三级：ASM 任务报告、Host 任务报告、项目汇总报告；每一级都拆「测试结果报告」与「过程审计报告」两个 document 族（`results` / `audit`）。

- 事实源唯一：资产、发现、证据、判定、运行统计事件是唯一事实源；报告由专门的 **Report Writer 角色**基于「证据 Dossier」与报告 schema 生成，不是主测试 Agent 顺手写的快照，也不是纯模板拼接。
- Report Writer 编排：Host run 终态且证据同步后，系统自动把 `report_writer` 任务加入编排，daemon 认领执行；除项目汇总报告外，同时为 ASM/Host 子任务生成各自的测试结果报告与过程审计报告草稿。该角色可配置独立模型路由（设置 > 模型），默认继承 Host Pentest。
- 受控输入 Dossier：结构化 findings 与逐条证据素材（工具/方法/URL/命令/结果/关键事实）、证据索引（id/uri/hash/type，不嵌原文）、工具与成本统计、阶段时间线摘要，整体控制在模型上下文预算内；需要原文时 report_writer 用 resource_read 按需读取。
- 分两次 LLM 完整生成（结果报告一次、审计报告一次）：结果报告（执行摘要、授权与资产上下文、逐条漏洞含风险/CWE/影响/PoC/复现/测试方式/证据/修复、Benchmark/CTF 判定反馈、修复建议汇总；已验证漏洞与候选观察分组）与审计报告（过程概述、阶段时间线含关键里程碑、模型调用/Token/缓存/耗时、工具调用统计、证据与产物、Host run、Agent 动作与审计事件）；报告 agent 基于每条发现的证据素材补全 PoC/复现/目标/参数/方法，证据引用以可读编号（证据 1、证据 2…）呈现并链接证据浏览器；中文为主，专业术语保留英文。
- 证据校验器：生成结果校验必填字段、证据引用必须存在于索引、风险枚举、无编造即留空；校验失败有界重试，最终回退确定性模板。
- 生命周期与渐进维护：live_summary 随执行更新；阶段完成先固化确定性草稿，Report Writer 生成成熟草稿后进入 `draft -> in_review -> final`，final 冻结 `source_sha256`；results/audit 各自独立文档族，互不串扰。
- 性能：live 报告按签名缓存（约 10s），events 接口支持类型过滤；报告页双标签页展示，审计页懒加载；`view=latest/final` 命中已生成持久草稿时走快路径直接返回，不重复重建 live 报告。
- 项目报告通过 `aggregates_from` 关联其聚合的 ASM/Host 子任务及其报告版本。
### 6.6 确定性能力探针（少数兜底）与学习闭环

**主循环保持 LLM 自主**：默认路径始终是 模型自主侦察 → 构造 PoC → 执行验证 → 落库。确定性探针只作为“证明可枚举、且模型反复不稳定”的少数类兜底（当前仅弱会话、DOM XSS、安装/配置页未授权访问三类），本质是模型可选的一种工具，不作为编排强制，也不为新漏洞类扩展规则。

- 探针规格即数据：三类探针规格在 `CLASS_PROBE_SPECS`（探针模板、VERDICT 标记、原始信号、类别/CWE/风险）；实验室默认凭据在 `configs/lab-module-profiles.yaml`（数据文件）。探针候选第一来源是 Agent 在测试中观测到的 URL/参数/模块索引/事件，通用语言级词表只作兜底。
- 执行器：控制面直接跑有界探针——setup/install 未授权（未认证 GET + 安装/重置表单标记）、弱会话（认证会话下表单生成 ≥5 次，Set-Cookie 顺序/单调判定）、DOM XSS（真实 location fragment 载荷 + 浏览器执行后 title/DOM 突变判定）。探针优先复用运行期模型创建的 Netscape cookie jar，失败再回退实验室默认凭据登录。
- 证据同契约：探针输出走标准 tool-envelope + EvidenceReference 落库，summary 携带 `VERDICT:<CLASS>_CONFIRMED` 标记，确定性完成层（`evidence_signals`）按同一注册表确认，报告与证据浏览器自动可见，不产生假阳性。
- 新漏洞类 = Agent 提议 + 人审核：Agent 在测试中发现新类时可通过 `proposed_probe_specs` 契约提议规格（class/模板/VERDICT 标记/类别/CWE/证据标准/理由）；系统做真实性与安全性校验后入候选，人工批准后由系统写入 `configs/probe-specs.yaml`（带审计），完成层自动扩展该类判定标记。核心编排与报告链路无需改动。
- 学习闭环（证据回流）：Host 确认发现蒸馏为 learned 模式（`runtime/state/evidence-learned.json`，按通用技术栈组件/版本聚合），批准后 `cve_lookup` 与工作台引导可复用；已验证 payload 沉淀为 learned 候选（`runtime/state/payload-learned.json`），批准并入 `configs/payload-library.json`，`payload_generate` 带来源复用。审核统一在“设置 > 情报治理”完成。
- 触发与去留：探针与学习蒸馏在 Host 终态、报告生成前自动执行（按运行去重）；某类由模型连续多轮自主确认后，对应探针按去留指标移除，避免规则库膨胀。

## 7. 语义化流量与浏览器 harness

### 7.1 语义化流量 journal 与 Burp 形态工具

每次 HTTP 相关工具执行（curl/httpx/nuclei/ffuf/browser/replay/intruder）自动投影为 ExchangeIntelligence，模型读取语义而不是原始报文：

| 投影字段 | 内容 |
| --- | --- |
| 参数表 | query/form/json 参数及其取值 |
| Cookie | 请求携带的会话与追踪 Cookie |
| 认证标记 | login/session/jwt/token/oauth 等信号 |
| WAF/挑战标记 | challenge/captcha/waf/瑞数/Cloudflare/Akamai 等信号 |
| 技术栈提示 | nginx/apache/php/java/spring/node 等指纹 |
| 插入点 | 每个参数 → `query:<key>` / `json:<key>` 等可测插入点 |

在此基础上提供 Burp 形态原语：

| 原语 | 能力 | 判定/约束 |
| --- | --- | --- |
| HttpRequestTemplate（Repeater） | query/form/json/header/body/path 六类插入点的请求编辑与重放 | 执行前 RoE + Scope 校验 |
| Intruder | 单个插入点跑 payload 集 | 状态码 / 长度区间 / 正则 / 时间窗 / 布尔差分五种判据独立打标 |

所有重放与模糊测试结果自动进入通道状态、交换历史与证据轨迹。

### 7.2 挑战感知浏览器 harness

现代 Web 目标常被 JS 挑战（瑞数/Cloudflare/Akamai/AWS WAF）或验证码门禁。系统通过持久浏览器会话解决“挑战只过一次、会话处处复用”：

| 能力 | 工具/机制 | 作用 |
| --- | --- | --- |
| 会话持久化 | `browser_session_*` | Cookie 存储与复用，已解决状态在 correlation group 内共享 |
| 挑战分类 | `browser_session_observe` + 挑战检测 | 从响应头/正文/状态识别挑战类型并给出推荐动作（browser_solve / captcha_human） |
| 挑战执行 | `browser_challenge_solve` | 观察级执行挑战页面，等待 network idle，收集可重放 Cookie |
| 页面验证 | `browser_verify` | 加载/保存 cookie jar、页面内 JS 执行（evaluate） |
| SPA 快照 | `spa_snapshot_record` | 记录路由、API 调用、DOM 特征与 JS 求值结果，配合 `spa-js-surface-mapping` 不漏 JS-only 端点 |

## 8. 情报与工具面

### 8.1 指纹 → CVE 情报闭环（自维护基线）

技术栈/版本指纹识别后经 `cve_lookup` 查询 CVE 情报，三层来源按成本与确定性排序：

1. **确定性基线**（`configs/cve-curated.json`，离线零成本）：审核过的组件→版本→CVE 映射，覆盖常见靶场与高频组件（jQuery、Apache HTTPD、OpenSSH、PHP、Nginx、Tomcat、Spring Boot、Log4j、OpenSSL、Solr、bash、Struts2、phpunit、WebLogic 等）；
2. **外部情报源**：`cve` MCP 连接器（CIRCL/NVD/OSV/EPSS/AttackerKB 等）与知识库 CVE 文档；
3. **自维护学习**：外部查询命中基线未收录的组件→版本→CVE 时，系统自动写入运行时学习库（`runtime/state/cve-learned.json`）作为候选；admin 在“设置 > 情报治理”审核，批准后并入确定性基线，后续同一组件的查询离线即可命中。`configs/cve-curated.json` 是唯一权威数据文件，代码不携带内嵌副本；基线因此随真实使用自动增长，无需针对新组件逐个追加专用规则。

查询按 engagement 缓存 24 小时；已知漏洞候选进入通道验证队列并标记高优先级。

### 8.1.1 一键 URL/仓库目标摄入

创建 Engagement 时可直接提供 `root_urls`（如 `POST /engagements {"root_urls": ["http://target/login.php"]}`）：系统把 URL 归一化加入授权范围、ingest 为 URL 资产并立即批准（operator 显式授权），随后在后台启动 Stage1 Web 攻击面评估。相比“手动 ingest + approve + probe + graph”四步，一次 API 调用即进入完整流程；URL 资产与域名/IP 资产同样进入 Host Handoff 与 Stage2 隔离 run。

### 8.1.2 漏洞类 payload 库（自维护）

`payload_generate` 提供按漏洞类（SQLi/XSS/命令注入/SSTI/路径穿越/XXE/SSRF/开放重定向/上传/IDOR/JWT）生成的有界 payload 集（带 url/upper/unicode 编码变体），作为 Agent 组合测试的通用起点；真正的上下文定制由 Agent 结合工具自行构造（实测：Shellshock 的 `() { :; }`、JNDI 的 `${jndi:ldap://...}` 均由模型自主生成，不在库内）。payload 基线为数据文件（`configs/payload-library.json`），是唯一权威源，代码不携带内嵌副本。Agent 在通道验证中给出 `confirmed` 且记录实际 payload 的结果时，worker 自动抽取为学习候选（`runtime/state/payload-learned.json`）；admin 也可在“设置 > 情报治理”手动提交；批准后固化进基线——与 CVE 基线同一“审批即基线”语义，系统随真实使用自增长，无需为每个新 payload 改代码。

候选准入由服务端统一把关：CVE 学习候选要求合法 `CVE-YYYY-\d{4,}` 编号与合理组件名；Payload 候选拒绝空值/控制字符/退化重复，且与基线去重。审批操作在 Web“设置 > 情报治理”面板完成（admin 可见：候选列表、来源、时间与批准/拒绝）。

### 8.2 工具注册表与执行治理

**注册表契约**：`configs/tool-registry.yaml` 声明经过审核的 adapter contract——语义参数、目标类型、阶段、风险、超时、parser、重试与动态策略；未注册二进制不会成为结构化 Tool，避免模型调用幻影工具。
- 模型计价：`configs/model-pricing.json` 中显式给出的价格是权威值（运营者审定、优先于任何兜底）；LiteLLM 随包价目表（`LITELLM_LOCAL_MODEL_COST_MAP=true` 离线使用，升级 litellm 可同步内置价目）仅为未显式定价的模型提供兜底；`runtime/config/model-pricing.json` 支持深合并覆盖。Web 模型选择器与计价目录同步（仅暴露在售模型，常见模型可选手填兼容）。
- 策略数据外化：`configs/tool-policy.yaml`（工具优先序/节点禁用前缀/工具提示）、`configs/model-hints.yaml`（节点 fast/strong 模型提示）、`configs/skill-family-rules.yaml`（Skill 推荐规则）、`configs/stage-gates.yaml`（阶段质量门）均为数据文件，代码不再携带内嵌副本，环境变量可覆盖路径。

**双通道治理**：工具执行分两条路径——确定性 bootstrap 通道（无 LLM 判断的自动通道，声明式命令策略，失败输出 `failure_class` 与 `repair_hint`）；LLM 驱动通道（模型通过原生适配器与通用 shell 执行，由 PolicyEngine、RoE 与一次性 Gate 决定放行）。只读工具同轮以有界线程池并行执行并保持顺序与事件语义；写/门禁工具保持串行。

**目录稳定性与缓存**：核心编排/skill/交互/攻击链/身份工具在模型可见目录中强制保留，不受工具上限截断；角色必需场景工具（扫描/验证/浏览器/payload）按角色与阶段优先进入目录并绕过上限；Host 阶段所有节点共享固定公共工具稳定前缀（harness、Knowledge、Skills、Interaction、cve_lookup），阶段专用工具按序追加，使 Provider 前缀缓存不因节点切换失效，缓存命中率目标 90%。

### 工具总表

下表按能力组列出系统可用的工具契约。同一能力组内工具按风险分级，实际执行受 Scope、风险模式、RoE 与 Gate 约束。

| 能力组 | 工具 |
| --- | --- |
| 目标发现 | `nmap_host_discovery`、`nmap_ping_sweep`、`arp_scan_discovery`、`fping_sweep` |
| 端口与服务 | `nmap_scan`、`nmap_service_scan`、`rustscan_fast_ports`、`masscan_fast_ports`、`fscan_intranet_enum` |
| Web 枚举 | `curl_http_probe`、`whatweb_fingerprint`、`httpx_probe`、`nikto_web_scan`、`ffuf_content_discovery`、`gobuster_content_discovery`、`feroxbuster_content_discovery`、`katana` |
| 漏洞与 CMS 验证 | `nuclei_fingerprint`、`nuclei_safe_templates`、`sqlmap_safe_probe`、`wpscan_fingerprint`、`searchsploit_lookup` |
| TLS 与边界分析 | `tlsx_probe`（证书/TLS 指纹）、`cdncheck_probe`（CDN/WAF/云检测） |
| 通道验证与浏览器 | `webshell_probe`、`proxy_request`、`browser_verify`、`browser_challenge_solve`、`hydra_configured_credential_check`、`hydra_wordlist_brute` |
| 参数与内容发现 | `arjun_parameter_discovery`、`wfuzz_parameter_fuzz`、`cewl_wordlist`（站点词库生成） |
| Web 流量 harness（自建） | `http_replay`（Repeater）、`http_intruder`（Intruder，状态码/长度/正则/时间窗/布尔差分） |
| 浏览器会话与 SPA（自建） | `browser_session_create`、`browser_session_observe`、`browser_session_mark_solved`、`browser_session_list`、`spa_snapshot_record`、`spa_snapshot_list` |
| PoC 契约（自建） | `poc_contract_create`、`poc_contract_verify`、`poc_contract_list` |
| OOB 回调验证 | `interaction_start`、`interaction_poll`（HTTP + LDAP + DNS） |
| 情报（自建） | `cve_lookup`（确定性基线 + 学习库 + cve MCP/知识库挂接） |
| Windows/内网协议 | `smbclient_enum`、`enum4linux_ng`、`netexec_protocol_enum`、`xfreerdp_connect_check`、`evil_winrm_connect_check`、`smbmap_share_enum`、`impacket_secretsdump`、`impacket_psexec`、`impacket_mssqlclient` |
| DNS 枚举 | `dnsrecon_enum`、`dnsx_probe` |
| 凭据与离线分析 | `credential_candidate_query`、`john_offline_audit`、`hashcat_offline_audit` |
| Token 与构造助手 | `jwt_tool_analyze`、`ysoserial_generate`、`phpggc_generate` |
| 服务审计 | `ssh_audit_scan` |
| Metasploit | `metasploit_module_search`、`metasploit_module_info`、`metasploit_module_options`、`metasploit_check`、`metasploit_module_run`、`metasploit_exploit`、`metasploit_console_rpc`、`metasploit_workspace_state`、`metasploit_session_list`、`metasploit_session_action`、`msfrpcd_status_check` |
| Burp 分析调试（可选） | `burp_status`、`burp_active_scan`、`burp_scan_status`、`burp_findings` |
| ZAP | `zap_status`、`zap_spider`、`zap_active_scan`、`zap_scan_status`、`zap_findings` |
| API 契约测试 | `api_contract_import`（OpenAPI/Swagger/Postman）、`api_contract_list` |
| API 端点验证编排（自建） | `api_contract_plan`（端点矩阵 → 通道验证工作单） |
| 动态载荷生成（自建） | `payload_generate`（SQLi/XSS/命令/SSTI/遍历/XXE/SSRF/重定向/上传/IDOR/JWT + 编码变体） |
| 暴露源码密钥扫描（自建） | `secret_scan_run`（artifact 内凭据扫描，输出脱敏） |
| 代理与隧道会话（自建） | `proxy_session_start/status/stop`（mitmdump 抓包代理 / socat TCP 转发） |
| Kali 本地执行与文件 | `local_shell_command`、`kali_bash_exec`、`kali_bash_status`、`kali_bash_kill`、`local_file_read`、`local_file_list`、`local_file_write_artifact`、`target_shell_command`、`python_probe_runner` |
| 工具发现与注册 | `tool_inventory_query`、`tool_registration_propose`、`tool_registration_enable` |
| Knowledge | `knowledge_search`、`knowledge_get_chunk`、`knowledge_get_section`、`knowledge_graph_expand`、`knowledge_verify_citation`、`knowledge_get_document_metadata` |
| Skills | `skill_search`、`skill_load`、`skill_unload`、`skill_suggest`、`skill_chain` |
| Agent 协作 | `agent_view_graph`、`agent_spawn`、`agent_send_message`、`agent_wait`、`agent_finish`、`agent_stop` |
| 跨主机攻击链 | `attack_chain_view`、`attack_chain_advance`、`attack_chain_rollback` |
| 测试身份 | `test_identity_read`、`test_identity_register` |
| 动作治理（自建） | `action_classify`、`action_register`、`action_mark_executed`、`action_rollback`、`roe_check` |
| 词库 | SecLists（目录/参数/子域/弱口令/payload） |

工具契约统一由 `configs/tool-registry.yaml` 注册，执行前经过 Scope、风险模式、RoE 与 Gate 校验；新能力按同一契约、风险分级、RoE 兼容性与通道归因验收后接入。

### 8.3 MCP

MCP 是外部能力边界，接入与治理路线：

| 步骤 | 动作 | 说明 |
| --- | --- | --- |
| 1 | 服务器配置 | stdio 命令或 HTTP 地址，保存密钥白名单 |
| 2 | 只读 probe | 仅 `initialize` 与 `tools/list`，不执行工具 |
| 3 | 目录原子刷新 | 保存完整工具目录与 Schema |
| 4 | 用户审核 | 服务器来源、启动方式、完整能力目录 |
| 5 | 服务器级批准与启用 | 当前及以后发现的工具整体可用 |

每个 MCP 子进程只接收该连接器允许的密钥；MCP 公共情报按 Knowledge 处理，不能自动升级为目标观察证据。MCP resources 由系统读取并暴露为上下文资源，与工具目录同受服务器级批准治理；连接器离线时，上下文会提示可用的原生替代工具，而不是静默失败。

## 9. 动作治理与授权边界

### 9.1 Rules of Engagement（RoE）

真实目标绑定持久授权：范围根与拒绝模式、允许的 HTTP 方法、破坏性等级上限（0–4）、是否允许认证测试/Canary/OOB 回调、时间窗与备注。平台层在每次动作前做 RoE 校验（scope 匹配、方法允许、破坏性上限、许可标记），越界动作直接拒绝并记录；没有 RoE 时使用保守默认（仅读/扫描、不允许认证与回调）。

### 9.2 破坏性指数、补偿与回滚

每个工具调用按破坏性指数分类，参数内嵌 `rm -rf`、`DROP TABLE`、`DELETE FROM`、`shutdown` 等标记自动升级：

| 指数 | 类别 | 示例 | 补偿/门禁 |
| --- | --- | --- | --- |
| 0 | 读 | 资源读取、检索 | 无 |
| 1 | 扫描 | nmap、nuclei、http_replay GET | 无 |
| 2 | 探测 | sqlmap_safe_probe、http_replay POST | 无（RoE 校验） |
| 3 | 写入 | 文件写入、上传 | 登记补偿动作 + 人工门 |
| 4 | 持久化 | RCE、webshell、命令破坏 | 强制人工门 + 回滚预案 |

写操作自动生成补偿动作（删除创建文件、恢复记录、撤销账号/token、移除 webshell）。动作生命周期为注册 → 执行 → 回滚，全程持久审计，动作台账在 Web 可见。

### 9.3 阶段质量门（Stage Gate）

每个阶段（资产 → 通道 → 验证 → PoC → 报告）在进入下一阶段前必须满足显式判据：数量门槛（approved assets、evidence refs、validated PoCs 等）、覆盖率比例（web coverage ≥0.8、work order 覆盖 =100%）与布尔标志（report_ready）。门禁结果持久化并给出精确 blocker，不满足时任务停留在本阶段修复，避免带病推进。

## 10. 编排与协作

### 10.1 LangGraph 执行主干

全局图包含十一个产品节点，`NetSecGraphExecutionRuntime` 统一管理 compiled graph、Graph Run、thread/branch、Checkpoint、Resume、Fork 与 Mission/Conversation 映射：

| 节点 | 角色 | 主要输出 |
| --- | --- | --- |
| `operator_intake` | Supervisor | 规范化意图、初始计划、下一步 |
| `scope_confirmation` | Human Gate | Scope、风险模式、配额和批准资产 |
| `web_asset_discovery` | Web Asset Intelligence | 候选资产、来源、Knowledge/Evidence 引用 |
| `asset_review` | Human Gate / 自动批准 | 已批准资产集合 |
| `web_surface_assessment` | Web Asset Intelligence | Web/API 攻击面、候选发现和阻塞项 |
| `stage1_summary` | Web Asset Intelligence | 覆盖摘要、缺口、攻击路径与 Handoff 输入 |
| `target_selection` | Human Gate | Stage 2 目标和 Handoff |
| `host_pentest` | Host Pentest | Host 子图、观察和证据 |
| `evidence_judge` | Evidence Judge | 等级校准、降级、修复或接受 |
| `skill_distiller` | Skill Distiller | 测试经验草稿 |
| `report_recovery` | Supervisor/Report | 报告生命周期、恢复信息和终态 |
| `eport_writer` | Report Writer | 基于证据 Dossier 生成测试结果报告与过程审计报告，证据校验防编造 |

图在同一线程上以 Worker 代际为单位推进；服务处理器异常会保留 `handler_mode` 审计信息，路由据此停留在失败节点而不是跳转。

### 10.2 调度、租约与 Worker 池

Agent Worker 池默认启用：daemon 按 worker kind 轮询领取任务，认领通过 dedupe_key 与 lease 校验保持原子；lease 带 TTL 与心跳，过期任务可被重新认领，owner 校验防止并发执行同一任务。Worker-pool 策略采用 fail-closed：策略文件不可读时直接跳过整个 engagement，避免控制面繁忙时恢复已暂停/归档项目造成 CPU 空转与模型 token 浪费。daemon 把任何非终态后代（failed/blocked/暂停）都视为阻塞新重试的来源；模型输出 deferred 不是合法状态，运行时按内容映射为 blocked（需人工）、completed（带 unresolved+repair）或 failed（无修复计划），一个失败节点最多产生一个后继，从根本上防止重试风暴。在 `manual_review` / `open_mode` 下，Host Start 门按风险模式自动批准并启动 Stage 2，不需要额外人工点击；`safe_mode` 下仍要求先显式切换风险模式。

### 10.3 Hooks、定时任务与通知

- **Hooks**：可配置扩展点（before/after tool、pause、resume 等），在“设置 > 治理与自动化”中管理，派发全程审计。pause 通过 `signal_agent_task_interrupt` 触发 worker 进程内真实中断，在安全边界暂停，而不是仅更新元数据。
- **定时任务**：rescan 会实际创建 `passive_recon` runtime task，report 会写入报告生成请求；由治理面板管理并支持立即检查。
- **通知**：worker-report 与 action_request.created 即时派发，内置默认规则（人工门等待、失败、预算超限）；Web 通过 `/notifications/stream` SSE 订阅并支持系统通知，Outbox 持久化全部通知。

### 10.4 规划器与 Plan-then-Execute

首轮输入先由 Planner 层产出结构化执行计划：从 Scope 确认 → 被动发现 → DNS 归属 → Web 攻击面 → 安全验证 → Stage 1 摘要 → Host 目标选择 → Host 深测 → 报告恢复的完整步骤链，每步声明 worker kinds、Gate、依赖与成功标准。运行中追加或纠正指令通过 `operator-intake:amend` 重新做意图识别与目标提取，输出六类修订；`scope_add` 生成人工确认卡，澄清类信息并入后续规划回合。

### 10.5 动态 Agent 协作与子 Agent

固定的 LangGraph 节点定义“阶段必须做什么”，但模型可以在节点内部通过 `agent_spawn` 拆出子 Agent：每个子 Agent 在创建时获得独立的证据命名空间（`subagent:<agent_id>`）、结构化父上下文（任务书 / Scope / 风险模式 / 父级已知事实 / 不要重复事项 / 结果去向 / 必要引用）和独立预算（单次与总轮次、Token、墙钟、工具墙钟、TTL），并继承父级授权范围与风险模式。`agent_send_message` 投递结构化消息并可中断正在执行的模型调用，`agent_wait` 等待时释放租约且不消耗模型轮次，`agent_finish` 提交结构化完成报告（含完成契约校验：`result_summary` / `findings` / 建议 / 证据引用必须满足 Profile 的 `result_schema`），`agent_stop` 支持级联停止。Agent 图是事件的投影，控制面重启后从事件流重建。系统级专家 Profile 决定“专家如何组装”（角色、worker 契约、工具集、轮次上限、完成契约与预算），模型仍负责“是否拆、拆什么、具体任务”。

子 Agent 生命周期有平台兜底：显式预算耗尽或 watchdog 超时会把子 Agent 置为失败并生成结构化失败报告投递给父级，而不是静默重试或永久等待。子 Agent 并行状态一致性由确定性检查保证：已派生但从未终止的悬空 Agent、消息投递到未注册对象、长期无消息的“饿死”Agent 都会在一致性报告中暴露；报告持久化并可在结果被信任前检查。父级接受子 Agent 证据时产生 `agent_graph.evidence_accepted` 审计事件，按子 Agent id 记录验收账本，多个子 Agent 并发完成不会互相覆盖。

### 子 Agent 协作路线

```mermaid
flowchart LR
    Parent[父 Agent] --> View[agent_view_graph 查看现有专家]
    View --> Spawn[agent_spawn 创建子 Agent<br/>结构化 parent_context<br/>独立证据命名空间 - 独立预算]
    Spawn --> Run[子 Agent 独立执行<br/>命名空间内产出证据]
    Run --> Wait[agent_wait 挂起等待<br/>释放租约不耗轮次]
    Wait --> Msg[agent_send_message 投递结构化消息<br/>可中断模型调用]
    Msg --> Run
    Run --> Finish[agent_finish 完成契约校验<br/>result_schema + 命名空间内证据引用]
    Finish --> Accept[父级验收合并<br/>agent_child_evidence_refs 账本<br/>evidence_accepted 审计事件]
    Run --> Fail[预算耗尽 / watchdog 超时<br/>failed + 结构化失败报告]
    Fail --> Accept
    Accept --> Check[子 Agent 一致性检查<br/>悬空 - 未知收件人 - 饿死]
    Parent --> Stop[agent_stop 级联停止]
```

### 10.6 并行工具执行

同一模型轮次内相互独立的只读工具调用以有界线程池（默认 3）并行执行，保持调用顺序、事件顺序与失败语义与串行一致；EvidenceStore/SessionStore 写入加锁保证并发安全；写/门禁工具保持串行。

### 10.7 ChannelGraph 深测看板

深测看板把通道状态、攻击链与 Agent 位置投影为统一图：

| 节点/边 | 内容 | 用途 |
| --- | --- | --- |
| 通道节点 | 状态、难度、归因、相关性、证据数 | 一眼看到谁值得继续测 |
| 攻击链节点 | 步骤、当前步、状态 | 跨主机推进与回滚入口 |
| Agent 节点 | 谁在测什么 | 并行工作可见 |
| `evidence_link` 边 | 通道证据与链证据交集 | 证据继承可视化 |
| `working_on` 边 | Agent 与通道关联 | 归属清晰 |

用户可对单个通道下发结构化转向指令（换工具、暂停、升级为 PoC、调整并行），指令按语义执行并写入审计；看板同时展示共享 blocker 汇总、优先级通道与运行统计。

### 10.8 编排模式：Supervisor + Evaluator-Optimizer + Parallel Join

整体执行模型是“确定性三层骨架 + 有界编排者 Agent”，而不是一个全局总 Supervisor 替所有决策把关：`operator_intake` 理解目标并进入 Stage 1 / Stage 2 子图。Stage 1 的任务级并行由 Supervisor 负责阶段调度与结果汇总；Stage 2 的每个 Host Run 由持久 Run Agent 充当有界编排者——它持有该 Run 的 checkpoint、租约与滚动上下文，串行推进自己的节点，多个 Run 之间并行；Evidence Judge 是独立裁判，不并入 Run Agent 的自我汇总。在每个 Agent 内部，Worker 微循环就是标准 ReAct Loop。Evaluator-Optimizer 以正式形态内建：Evidence Judge、停滞检测与 EvalReport 共同构成评估器，输出反馈（repair_actions、偏差记录、评估驱动路由）作为优化器输入，驱动“换工具、换假设、修复或降级”的闭环。并行执行统一经过显式 Join：只读工具批并行后按原顺序合并，子 Agent 完成报告经 `agent_finish` 汇总并由父级验收证据，全部后代终态后才继续图推进。

### 10.9 多角色参与矩阵与预置子 Agent Profile

多角色不是把同一模型复制多份，而是按“阶段职责 × 执行边界”分工。下表说明每个角色/执行体在哪个阶段参与、做什么，以及与 Stage 2 有界编排者（Run Agent）的关系：

| 角色 / 执行体 | 参与阶段 | 职责 | 与 Run Agent 的关系 |
| --- | --- | --- | --- |
| Supervisor | Stage 1 全程、Stage 2 门与报告边界 | 理解用户目标、阶段调度、跨阶段决策与结果汇总 | 不直接推进 Stage 2 节点；Stage 2 的推进者是 Run Agent |
| Web Asset Intelligence | Stage 1 资产发现、Web Surface、安全验证 | 资产/边界判断、攻击面与候选发现 | 可作为子 Agent Profile 的模型角色（如 web_surface_prober、access_strategy_researcher） |
| Host Pentest | Stage 2 主模型角色 | 主机服务验证、漏洞假设、L1–L5 proof-loop 的模型决策 | Run Agent 按该角色配置 provider/模型并串行推进节点 |
| Knowledge | 任意阶段的检索增强 | Query Rewrite、知识检索、图谱候选提取 | 子 Agent Profile knowledge_deep_dive 使用该角色 |
| Evidence Judge | 节点边界 | 证据等级判定、降级、修复路由、独立复核 | 独立裁判，不并入 Run Agent 的自我汇总 |
| Skill Distiller / Reviewer | 经验沉淀 | 从成功任务提取、审核测试经验 | 独立 worker，不占 Run Agent 槽位 |
| Report Writer | Host 终态后的报告边界 | 基于证据 Dossier 生成项目/ASM/Host 的测试结果报告与过程审计报告 | 独立报告角色，不参与 Host run 推进 |
| **Run Agent（有界编排者）** | Stage 2 每个 Host Run | 持有一个 Run 的 checkpoint、租约与滚动上下文，串行推进该 Run 的节点，多 Run 并行 | **不是可配置的模型角色**：它是 Stage 2 的执行编排机制；设置→模型中的角色列表不需要、也不应该出现它 |

系统内置 8 个可被 `agent_spawn(profile=...)` 引用的专家 Profile；Profile 决定“专家如何组装”（角色、worker 契约、工具集、轮次上限、完成契约与独立预算），模型仍负责“是否拆、拆什么、具体任务”：

| Profile | 名称 | 角色 / worker | 关键工具 | 轮次上限 | 完成契约 / 预算 |
| --- | --- | --- | --- | --- | --- |
| `subdomain_recon` | Subdomain Recon Specialist | web_asset_intelligence / passive_recon | subfinder、amass_passive、httpx_probe | 8 | 无额外契约 |
| `web_surface_prober` | Web Surface Prober | web_asset_intelligence / web_surface | httpx_probe、whatweb_fingerprint、curl_http_probe、wafw00f | 8 | 无额外契约 |
| `sql_injection_validator` | SQLi Channel Validator | web_asset_intelligence / safe_validation | sqlmap_safe_probe、curl_http_probe、httpx_probe | 8 | result_schema：require_findings、min_summary_chars=20、finding_prefix=evidence: |
| `xss_validator` | XSS Channel Validator | web_asset_intelligence / safe_validation | browser_verify、curl_http_probe、httpx_probe | 8 | 无额外契约 |
| `evidence_reviewer` | Evidence Reviewer | evidence_judge / evidence_judge | resource_read、knowledge_search | 6 | 无额外契约 |
| `knowledge_deep_dive` | Knowledge Deep-Dive Specialist | knowledge / knowledge_retriever | knowledge_search、knowledge_get_chunk、knowledge_graph_expand | 6 | 无额外契约 |
| `access_strategy_researcher` | Access Strategy Researcher | web_asset_intelligence / web_surface | online_search、resource_read、curl_http_probe、browser_challenge_solve | 10 | 无额外契约 |
| `web_access_control_validator` | Web Access-Control Validator | web_asset_intelligence / safe_validation | curl_http_probe、httpx_probe、browser_verify、resource_read | 10 | 无额外契约 |

每个 Profile 的独立预算（单次/总轮次、Token、墙钟、工具墙钟、TTL）可在“设置 > 子 Agent”查看与调整；0 表示继承角色默认。完成契约在 `agent_finish` 时由控制面强制校验，证据引用必须落在子 Agent 自己的命名空间内。

## 11. 学习闭环与遥测

### 11.1 学习闭环

通道失败归因（dominant failure mode）跨通道聚合（默认 ≥2 通道）生成学习推荐：推荐带证据引用（无证据草稿不进入审核）并建议对应 Skill；推荐可忽略、排队或直接“蒸馏”——复用成熟蒸馏管线生成 Skill 草稿，进入既有审核流程后入库。

```mermaid
flowchart LR
    J[ChannelTestJournal 失败归因] --> A[跨通道聚合 dominant failure mode]
    A --> R[学习推荐<br/>证据引用  -  建议 Skill]
    R --> Q[队列 queue]
    R --> I[忽略 ignore]
    Q --> D[蒸馏 distill<br/>复用 skills - draft 管线]
    D --> Draft[Skill 草稿]
    Draft --> Review[审核 - 证据 - 脱敏 - 适用条件]
    Review --> Publish[发布入库]
    Publish --> New[新任务复用]
```

### 11.2 能力使用遥测

每次工具调用按来源（native/mcp/skill/knowledge/interaction）与阶段自动记账；阶段门评估进入漏斗；`/capability-usage` 快照输出按来源总量、Top 工具、阶段漏斗、通道难度分布与未用注册工具清单。Channel Journal 摘要内自动附带 dominant failure mode 对应的 recommended_skills，让模型直接看到可用 skill（上下文内触发），机制不再空转。

统计口径以持久化的 model-call 与 tool-call 事件为准（worker 上报仅作补充），任务维度不再出现“0 工具 / 0 token”空值；分析端点启用事件窗口上限（analytics 5k、spans/graph 3k）与按 engagement 的 10s 响应缓存，轮询保持秒级。缓存命中率只有在确有缓存测量时才显示数值，无测量显示占位符而不是 0%。端到端 span 树覆盖 run/execution/turn/tool 四层，前端可回放；成本与延迟按工具与节点归因，供阶段预算和模型降权使用。

## 12. LLM 与上下文装配

LiteLLM 是统一模型后端依赖。模型配置维度：

| 维度 | 内容 |
| --- | --- |
| Provider | 官方 API、OpenAI-compatible 服务或本地 Ollama 连接信息 |
| Model | Provider 实际支持的模型 ID，不依赖硬编码列表 |
| Routing | 默认模型与角色覆盖（Supervisor/Web/Host/Knowledge/Judge/Distiller/Reviewer） |
| Advanced | 温度、最大输出、上下文、超时、重试与 Provider 特有参数 |
| Secret | API Key 只写入本地 secret store，不回显完整值 |

### 12.1 记忆体系

系统按成熟认知架构的五类记忆实现，全部落在领域模型上，不与通用记忆容器混用：

| 记忆类型 | 本系统实现 |
| --- | --- |
| 感知记忆 | ToolResultEnvelope：原始输出落 artifact（sha256），模型只见 preview/key_facts/findings；浏览器 SPA snapshot、HTTP exchange 同理 |
| 短期/工作记忆 | 单次认领内消息序列 + runtime task 状态（turn/lease/tool-loop）+ checkpoint 节点状态 |
| 长期记忆（事件型） | conversation_memory（事件派生 read-model，pinned/hot/warm/deferred）+ channel_journal（每通道尝试历史） |
| 长期记忆（语义型） | Knowledge 服务：文档→chunk→embedding→rerank→检索，带 citation/trust/TTL |
| 实体记忆 | 知识图谱（technology/service/product/version/cve/attack_technique/tool/evidence_requirement…）+ 资产图 + test_identities |
| 程序性记忆 | Skills：目录索引 + 按需加载；证据验收 → 蒸馏 → 人工发布 |

记忆写入侧形成“整理”闭环：阶段/任务结束时由 LLM 沉淀高优先级语义记忆（关键结论、失败原因、修复路径）；运行期观测到的新主机/URL/版本/凭据/端点自动投给图谱抽取管线（带候选审核门）；经验检索支持语义向量召回（按 memory_id + 内容哈希缓存，重复查询只 embed 新内容）；记忆提供合并/删除/纠偏操作并留审计。

### 12.2 模型路由与 Provider 管理

- **路由维度**：默认模型与角色覆盖（Supervisor/Web/Host/Knowledge/Judge/Distiller/Reviewer）；支持按节点/任务动态选模型；主 / fallback / replay / dry-run 四条通道。
- **健康与降权**：provider 能力探测（含文本工具协议兼容性）、健康/延迟驱动降权、本地 OpenAI 兼容端点自动发现，失败时自动切换 fallback。
- **上下文稳定前缀**：system 指令 + 29 个 Host 公共工具 schema 按字节稳定顺序前置，阶段专用工具按序追加，充分利用 Provider 前缀缓存；tool 消息有界压缩（summary、facts、findings、hints 各自设限），降低每轮未缓存 token。
- **预算分面**：per_run_token_budget / max_output_tokens / 检索预算 / 知识熔断；ASCII token 估算误差 <15%（单测覆盖），超预算时跳过工具批并暂停任务（系统级 budget_pause）。

每个 Agent 节点在调用模型前经过同一条上下文装配链（见下表），长输出不会完整塞入模型上下文：系统保留摘要、关键事实、结构化字段、Evidence 引用和 `artifact_uri`，模型需要细节时通过资源读取工具执行 head、tail、range、grep 或 JSONPath。Context Assembly 刻意保留四种来源（Knowledge、Skills、Tool/MCP Catalog、Observation/Evidence），不合并成一段“增强 Prompt”。

### 12.3 上下文装配流水线

| 步骤 | 来源 | 用途 | 约束 |
| --- | --- | --- | --- |
| 1 | Engagement/Mission/Conversation/Scope/RoE | 任务身份与授权边界 | 只读，权威状态 |
| 2 | 阶段目标/证据要求/配额/Gate | 当前节点任务书 | 输出契约驱动 |
| 3 | 最近消息 + 压缩摘要 | 对话连续性 | 摘要有界 |
| 4 | 角色/阶段可见工具目录 | 可调用能力 | 核心工具强制保留 |
| 5 | forced Skills + 按需 Skill | 方法注入 | 不携带旧证据 |
| 6 | Knowledge citation | 背景事实 | `evidence_eligible=false` |
| 7 | ToolResultEnvelope + artifact URI | 现场观察 | 按需读取，超限抑制 |
| 8 | 通道状态紧凑摘要 | 外部化记忆 | shared blockers/难度/推荐 |
| 9 | token/检索/超时预算 | 资源约束 | 硬上限 |

### 12.4 上下文数据的分层存储与重建

模型上下文是系统数据的“有界投影”，不是唯一存储。进入上下文的部分（系统指令、工具目录、任务书、事件增量、通道摘要、预算）每帧重新组装；不进入上下文的部分（原始工具输出、完整事件账本、图执行状态、运行时状态、审计记录）持久化在权威存储中，按需读取或重建。分层与存储位置如下：

| 数据域 | 进入上下文的形式 | 权威存储 | 用途与生命周期 |
| --- | --- | --- | --- |
| 系统指令与工具目录 | 字节稳定前缀（缓存友好） | 代码与配置派生，不单独落库 | 每帧固定注入；工具目录变化时重建缓存 |
| 任务与授权 | Scope / RoE / 阶段目标紧凑字段 | 控制面库 `control_plane_engagements`、`control_plane_assets`（SQLite 默认 / PostgreSQL 生产） | 每帧读取权威投影，只读 |
| 对话与执行事件 | 最近消息 + 有界压缩摘要（conversation memory） | 控制面库 `control_plane_events`（append-only 事件账本）+ 单 run `session/transcript.jsonl` | 跨 claim 不携带历史消息，由事件账本与 checkpoint 重建 |
| 图执行状态 | 节点 / checkpoint 摘要 | `runtime/state/langgraph-checkpoints.sqlite3`（生产可切 PostgreSQL） | Resume / Fork / Continue；跨重启恢复 |
| 原始工具输出与证据 | ToolResultEnvelope：preview / key_facts / findings + `artifact_uri`，不嵌原文 | `artifacts/runs/<run_id>/`：`timeline.jsonl`、`artifact-index.jsonl`、`evidence/`、`session/` | 模型需要细节时经 `resource_read` 按需读取；审计与报告引用 artifact |
| 通道与运行状态 | 通道状态紧凑摘要（shared blockers / 难度 / 推荐） | `runtime/state/channel-journal.json`，以及 `canaries.json`、`web-traffic.json`、`browser-sessions.json`、`poc-contracts.json`、`stage-gates.json`、`roe.json` 等 | 外部化记忆；可由事件账本重建 |
| 学习与情报 | `cve_lookup` / `payload_generate` 返回建议 | `runtime/state/cve-intel.json`、`payload-learned.json`、`evidence-learned.json`、`learning-loop.json` | 学习闭环读写，人工审核后生效 |
| 治理与审计 | 工具执行前后由 PolicyEngine 校验，事件留痕 | 控制面事件账本 + `runtime/state/governance-audit.jsonl`、`auth-audit.jsonl` | 不可变审计链，UI 与报告查询来源 |
| 配置与密钥 | 密钥绝不进入上下文；配置以默认值 + 运行时覆盖注入 | `runtime/config/*.json`；`runtime/secrets/*.env`（master key 加密） | 配置变更快照与回滚；密钥轮换审计 |
| 知识 / 图谱 | Knowledge citation（`evidence_eligible=false`） | PostgreSQL + pgvector（生产）/ SQLite 降级；`knowledge/objects`；Neo4j 或 SQL 图谱 | 检索按需注入，不随任务复制 |

重建原则：权威事件账本、checkpoint 与运行时状态是事实，模型上下文是每帧可重建的投影；跨 claim 不携带历史消息。压缩摘要、conversation memory、通道摘要都从权威存储派生，任何缓存丢失都可以重建，不造成任务状态丢失。

## 13. 风险、Scope 与人工审核

系统只保留三种风险模式：

| 模式 | 行为 | 典型用途 |
| --- | --- | --- |
| `safe_mode` | 只执行低风险、低影响动作；高风险动作被阻止 | 初次查看、只读发现 |
| `manual_review` | 模型可以规划全部能力，高风险动作生成用户可见 Gate | 推荐的授权测试默认模式 |
| `open_mode` | Scope 内允许模型自行决定全部行为，保留审计与证据判定 | 隔离靶场、明确授权且可承受影响 |

人工审核是绑定 Mission、Conversation、Graph node 和具体动作的 Action Request：Gate 显示目标、工具、参数摘要、风险、预期效果、证据要求以及批准后将进入的节点；批准只消费一次，刷新或重启后未处理 Gate 必须仍可恢复。

失败归因与自愈重试按下表分流：

| 失败类别 | 处理方式 |
| --- | --- |
| Scope 变更、Provider/密钥、配额、本地环境与 sudo、人工 Gate | 保持人工边界，生成可恢复的 Action Request |
| 输出契约（web_output_contract_rejected、structured_output_invalid 等） | 平台自动重试，最多 3 次，失败原因注入下一次上下文 |
| 知识/技能、证据缺口、普通运行时重试 | 平台自动重试，最多 2 次 |
| 重试预算耗尽 | 暴露可审计的 `ready_for_retry` 候选，而不是 `awaiting_user` |

## 14. Knowledge、RAG 与知识图谱

Knowledge 是提供可维护、可引用、可失效的长期事实层。推荐的 Kali 数据栈为：对象存储保存原始文件；PostgreSQL 保存文档、版本、chunk、引用、生命周期与投影状态的权威记录；pgvector 保存 `bge-m3` 1024 维向量；OpenSearch 保存 BM25 文本投影；Neo4j 保存审核通过的实体关系与资产攻击面投影；TEI 提供 cross-encoder 重排。SQLite 用于 Windows 初验和轻量 fallback。

### 摄取技术路线

```mermaid
flowchart LR
    S[upload  -  URL  -  prepared source] --> V[对象版本  -  content hash]
    V --> P[解析与文本清洗<br/>MarkItDown  -  pypdf  -  pdfplumber  -  HTML]
    P --> C[文档感知切分<br/>标题段落语义边界  -  Tree-sitter 代码切分]
    C --> PG[(PostgreSQL 权威版本  -  chunk 事务)]
    PG --> EMB[pgvector bge-m3 投影]
    PG --> BM[OpenSearch BM25 投影]
    PG --> GC[图谱候选提取<br/>按 chunk 隔离失败]
    GC --> R[人工确认]
    R --> NEO[Neo4j 投影]
```

投影采用幂等任务：先提交 PostgreSQL 权威版本，再由独立投影任务更新 pgvector、OpenSearch 与 Neo4j；旧版本在所有检索通道统一失效，失败投影进入可重试状态。图谱候选按文档版本重算：单 chunk 失败只标记部分覆盖，缺少原文引用的候选被拒绝；新版本发布替换该 source 的全部旧候选。

### 检索技术路线

```mermaid
flowchart LR
    Q[Agent 当前节点受约束查询] --> QR[Query Rewrite  -  术语扩展  -  元数据过滤]
    QR --> G{嵌入熔断}
    G --> M{多通道并行}
    G -.-> A[OpenSearch BM25]
    M --> A
    M --> B[pgvector HNSW]
    M --> C[PostgreSQL 元数据 - 精确引用]
    M --> D[Neo4j 1-2 hop 有界扩展]
    A --> F[RRF 融合]
    B --> F
    C --> F
    D --> F
    F --> R[TEI bge-reranker 有限候选重排]
    F -.-> O[输出 citation  -  ranking trace]
    R --> O
```

| 检索通道 | 后端 | 作用 | 降级行为 |
| --- | --- | --- | --- |
| 词法 | OpenSearch BM25 | 精确术语与关键词命中 | 查询嵌入熔断时直接走此通道 |
| 语义 | pgvector HNSW | 语义相似召回 | 后端超时进入有界降级窗口 |
| 元数据/引用 | PostgreSQL | 精确文档/版本/chunk/引用查找 | 始终可用 |
| 图谱 | Neo4j | 1–2 跳有界关系扩展 | 图谱不可用时跳过，不阻塞 |
| 重排 | TEI cross-encoder | 有限候选集排序 | 不可用时回退确定性 RRF 顺序 |

检索全程受控：单次会话设置总检索轮次、token 预算、超时与熔断；每个结果必须带 source version、chunk hash、citation 与 ranking trace。知识库检索可按任务整体关闭（任务级 `enable_knowledge` → intake 意图 → 运行时默认值），关闭后跳过查询改写、嵌入与重排，Skills、MCP 与原生工具不受影响。

Knowledge、联网资料和 MCP 公共情报统一标记为 `source=knowledge`、`evidence_eligible=false`；只有绑定批准目标且来自实际工具执行的现场结果才可标记为 `source=observation`。控制面把资产、服务、候选发现和攻击路径同步到 Neo4j，使知识图谱与攻击面图连通成跨域图。

## 15. Skills

Skill 保存“如何做”，Knowledge 保存“已知什么”。系统维护两类 Skill：技能插件（用户创建、外部下载或精选包，Agent 先读元数据再懒加载正文）与测试经验（成功任务自动沉淀，审核发布后显式加载）。精选实战 Skill 包括 `waf-challenge-bypass`、`captcha-challenge-handling`、`credential-leak-search`、`spa-js-surface-mapping`、`exposed-source-and-config-discovery`、`file-upload-validation`、`web-request-crafting` 等。

### 按需加载技术路线

```mermaid
flowchart LR
    Discover[目录 - 索引发现<br/>skills - 目录 - index.json] --> Meta[轻量元数据<br/>name - description - tags - CWE]
    Meta --> Search[skill_search 搜索候选]
    Search --> Load[skill_load 按需读取单个正文]
    Load --> Use[注入当前运行上下文使用]
    Use --> Unload[skill_unload 释放非强制内容]
    Use --> Chain[skill_chain 为验证链检索多个候选<br/>仍逐个加载]
    Forced[强制注入<br/>waf_blocked 到 waf-challenge-bypass 等] --> Use
```

| Skill 工具 | 时机 | 行为 |
| --- | --- | --- |
| `skill_search` | 遇到未知问题、需要候选方法时 | 按名称/description/tag/CWE/分类搜索元数据 |
| `skill_load` | 确定要使用某个方法时 | 读取单个正文并注入当前上下文 |
| `skill_unload` | 方法用完或上下文紧张时 | 释放非强制 Skill 内容 |
| `skill_suggest` | 当前发现提示下一步时 | 根据发现推荐 Skill |
| `skill_chain` | 需要串成验证链时 | 检索多个候选，但仍逐个加载 |

两种加载路径：Agent 按需加载（先元数据后正文，避免整个技能库塞入上下文）与系统强制注入（Stage 1 覆盖/候选发现命中规则时，把对应攻击 Skill 正文直接放进下一阶段上下文，例如 `waf_blocked` → `waf-challenge-bypass`、上传信号 → `file-upload-validation`、SPA 信号 → `spa-js-surface-mapping`）。用户在任务开始前显式选择的 Skill 属于 forced context，不会被自动卸载。

强制注入由已批准资产的 `waf_blocked` 覆盖、WAF 指纹和候选发现族自动触发，不等待模型自行调用 `skill_load`。Experience Skill 不默认进入 Agent 自动搜索目录；旧任务 Evidence 不会随 Skill 迁移到新任务。

## 16. MCP

MCP 用于接入系统外部的工具服务，不替代原生 Tool Runtime。接入与治理路线见第 8.3 节；默认 Kali 配置准备以下连接器：

| 连接器 | 用途 | 数据性质 |
| --- | --- | --- |
| GitHub Security | 代码/仓库安全情报 | Knowledge |
| CVE | 漏洞情报（VulnCheck/AttackerKB） | Knowledge，配合指纹形成候选 |
| OSINT | 公开信息检索 | Knowledge |

每个 MCP 子进程只接收该连接器允许的密钥；MCP 公共情报按 Knowledge 处理，不能自动升级为目标观察证据。MCP resources 由系统读取并暴露为上下文资源，与工具目录同受服务器级批准治理；连接器离线时，上下文会提示可用的原生替代工具，而不是静默失败。

## 17. 持久化、恢复与分支

PostgreSQL 是 Kali 产品部署的推荐权威数据库，SQLite 保留给 Windows 初验与轻量 fallback。控制面通过 append-only 事件和投影恢复 Mission、Conversation、Gate、报告、通道状态与 Agent 协作图；LangGraph checkpointer 恢复 thread/branch。恢复操作与语义如下：

| 操作 | 语义 | 保证 |
| --- | --- | --- |
| Pause | 停止领取新节点 | 已领取节点安全收尾 |
| Continue | 恢复同一分支 | 从当前图状态继续 |
| Resume | 从指定 Checkpoint 恢复同一 Mission | 不重复已完成工具调用 |
| Fork | 从持久 Checkpoint 创建并存 Conversation 分支 | 已消费 Gate 不被伪造为未执行 |
| 跨重启 | 事件流 + checkpoint + 运行时状态恢复 | 已完成代不重复物化 |

Checkpoint 用于恢复同一任务，Skill 用于在新任务中复用方法，两者不能互换。

跨 Host Run 隔离采用确定性守卫：`resource_read` 拒绝读取其他 Host Run 的证据路径并返回显式错误，杜绝因陈旧 run id 造成的跨目标读取。报告草稿按 Mission 持久化（Host Run 有 mission id 时写入 mission 作用域），与“审核与发布”面板的默认视图一致，避免实时摘要与草稿分属不同作用域导致不同步。

需要备份的权威数据包括 PostgreSQL 数据、Knowledge 原始对象、运行 Evidence 与最终 artifact、已发布 Experience Skills、`runtime/config` 与 `runtime/secrets`。OpenSearch 和 Neo4j 是可重建投影，但生产使用仍应配置快照和恢复流程。

### 17.1 权威数据与可重建投影的存储映射

| 数据域 | 权威存储 | 是否可重建 | 说明 |
| --- | --- | --- | --- |
| 控制面领域对象与事件账本 | `runtime/state/netsec-control-plane.sqlite3`（SQLite，WAL）/ PostgreSQL | 否（权威） | engagement、资产、审批、Host run、Web 评估，以及全部事件（模型调用、工具调用、Gate、审计、状态推进） |
| LangGraph 图执行状态 | `runtime/state/langgraph-checkpoints.sqlite3`（生产可切 PostgreSQL） | 否（执行现场） | Checkpoint / Resume / Fork 的持久状态 |
| 单 run 会话与证据 | `artifacts/runs/<run_id>/session/`、`timeline.jsonl`、`artifact-index.jsonl`、`evidence/` | 否（原始证据） | transcript、checkpoints、snapshots、context、llm-usage、原始 artifact |
| 运行时 JSON 状态 | `runtime/state/*.json` | 可由事件账本重建 | channel-journal、canaries、web-traffic、browser-sessions、poc-contracts、roe、stage-gates、cve-intel、payload-learned、evidence-learned、learning-loop、action-governance、api-contracts、spa-snapshots、subagent-consistency、hooks、schedules、notifications、capability-telemetry 等 |
| 审计与通知记录 | `runtime/state/auth-audit.jsonl`、`governance-audit.jsonl`、`notifications-outbox.jsonl` | 否（不可变审计） | append-only |
| 配置与密钥 | `runtime/config/*.json`；`runtime/secrets/*.env`（master key 加密） | 否 | 仓库只读默认值 + 运行时覆盖 |
| 知识文档与向量 | PostgreSQL + pgvector（生产）/ SQLite 降级；`knowledge/objects` 或 S3 | 索引可重建，原始文档权威 | OpenSearch / Neo4j 是可重建投影 |
| 已发布 Experience Skills | `runtime/approved-skills/` | 否 | 程序性记忆，人工审核发布 |

备份范围 = 权威列 + 原始证据 + 配置与密钥；所有“可重建”列只承担加速与检索，不参与任务事实恢复。

## 18. Web 产品结构

| 页面 | 用户任务 |
| --- | --- |
| Agent Cockpit | 新建会话、发送任务、查看消息/工具/Observation/Gate/通道状态和当前状态 |
| 目标与授权 | 项目化创建目标：项目名称、URL/域名/CIDR/ASN、RoE、风险模式、Benchmark 模式与证明通道；右侧项目列表支持使用/打开任务中心/重命名/删除，生成 Proj · 目标 统一命名 |
| 任务中心 | 两栏管理：左栏项目列表（聚合状态/子任务数），右栏项目详情与该项目下 ASM/Host 任务；任务动作统一为会话/结果/报告视图/重命名/删除；支持暂停、继续、Fork 和切换 |
| 资产 | 审核候选、查看来源关系、Web Surface、通道状态与批量操作、创建 Handoff |
| Host | 查看 L1-L5、Evidence Judge、Reflection、Checkpoint 与阶段质量门 |
| 深测看板 | 运行分析总览（模型/Token/成本/工具统计/失败，可切换与筛选的图表）、Span 链路回放、探测工作台（Stage 2）、ChannelGraph、Web 流量工具、Canary 生命周期、Playbook/回归运行 |
| 报告 | 三级报告（ASM/Host/项目）各含测试报告+审计详情双视图；实时摘要随执行更新、阶段完成自动草稿、人工审核发布、版本管理（in_review/final/superseded）、Benchmark/CTF 证明与判定反馈、证据跳转 |
| Knowledge | 上传/抓取、版本、检索、reindex、最近索引运行、图谱候选审核 |
| Skills | 技能目录（索引元数据 + 搜索过滤）、测试经验、学习推荐与蒸馏 |
| 设置 | 模型、子 Agent、边界与风险、存储与 Knowledge、工具、MCP、治理与自动化（Hooks/定时/通知/密钥/保留/配置审计）、系统状态与性能基准 |

前端遵循整体性能与状态同步原则：大列表虚拟化与懒加载、事件驱动的状态同步（任务中心/会话/资产页一致）、长操作后台执行并展示进度、批量操作对选中集统一生效、工具状态与 Kali 实际安装一致。Agent Cockpit 的中间时间线只展示与当前 Conversation 相关的用户消息、Agent 计划、Tool call、Observation、Evidence Judge、Reflection 和 Gate；右侧状态栏只表达当前 Mission 的阶段、Agent、正在运行的工具、待确认项、Evidence 数量、通道状态摘要、Knowledge/Skill 状态和下一步。Web 采用 key-based i18n。

## 19. 配置与秘密管理

| 路径 | 职责 |
| --- | --- |
| `configs/runtime.defaults.yaml` | 只读产品默认值和 Kali bootstrap 基线 |
| `configs/tool-registry.yaml` | 只读原生工具契约 |
| `runtime/config/` | Web 保存的系统、模型和 MCP 当前配置 |
| `runtime/secrets/` | 数据库、模型、MCP 和集成密钥 |
| `runtime/state/` | SQLite fallback、通道状态、Canary、流量、浏览器会话、PoC、治理、CVE、阶段门、RoE、遥测、学习推荐等运行时状态（存储映射见 17.1） |

Web 不改写仓库内默认配置。数据库、Embedding、搜索、图谱和对象存储属于重启生效配置；保存后由 UI 明确提示受控重启和必要的 reindex。正常部署不要求用户在每次启动前手工 export 大量环境变量。

## 20. 安全边界与执行沙箱

安全边界分为两层：逻辑级边界默认始终生效，OS 级 Docker 沙箱是可选增强；一次性 PoC 沙箱是内置的独立执行边界。

### 20.1 逻辑级边界（默认始终生效）

- 目标必须来自用户明确输入或经用户批准的候选资产；真实目标必须绑定 RoE。
- Scope 与 RoE 约束在工具执行前再次校验（ScopeGuard / PolicyEngine），不能只依赖 Prompt。
- 三种风险模式（safe / manual_review / open_mode）；破坏性指数 0–4，写/利用动作有补偿动作与回滚审计，越界动作在平台层拒绝。
- Human Gate 是一次性、可审计且可恢复的决定。
- 密钥不写入 Git、不进入模型上下文、不透传给无关 MCP。
- Knowledge 与 observation 严格区分；模型自述不作为证据。
- Skill 不携带客户目标、凭据、原始 Evidence 或会话转录。
- 原始工具输出和 Evidence 按目标、Mission、Host Run 隔离；`resource_read` 拒绝跨 run 读取。
- Web/API 默认只监听回环地址，首次 Kali 部署通过 SSH tunnel 访问；非回环绑定强制认证（fail-closed）。

### 20.2 OS 级 Docker 沙箱（可选，默认关闭）

- 开关：环境变量 `NETSEC_TOOL_SANDBOX=off|auto|docker`，默认 `off`（仅逻辑级门控）。
- 可沙箱工具：`local_shell_command`、`target_shell_command`、`python_probe_runner`；`kali_bash_exec` 是持久 Kali shell，在 `docker|auto` 模式下被拒绝，需改用 Docker 包裹的单次命令工具或关闭沙箱模式。
- 触发条件：工具 risk 为 high/critical，或声明 requires_policy_decision / requires_human_gate。
- 执行形态：`docker run --rm --network none --read-only --tmpfs /tmp -w /work -v {工作目录}:/work debian:stable-slim <命令>`。容器内无网络、rootfs 只读、`/tmp` 为 tmpfs；工作目录以读写挂载，保证证据产物仍落在 run 目录。
- 无 Docker 后端时回退本地执行并记录 warning（逻辑级门控仍然生效）。
- 默认关闭的原因：Kali 控制面正常运行依赖 `kali_bash_exec` 直接执行（工具链依赖宿主机）；开启 Docker 模式前需要准备 `debian:stable-slim` 镜像，并确认编排不再使用持久 shell 执行高危命令。

### 20.3 一次性 PoC 沙箱

`poc_sandbox_run` 提供独立的一次性执行边界：在 run 目录下创建 `poc-sandbox/<name>-<uuid>`，写入 `main.py` 与 `inputs.json`，有界超时执行，结束后清理；路径越界被拒绝。它用于验证单条 PoC，不承担整个测试流程的隔离。

### 20.4 浏览器与外部服务的边界

浏览器工具不提供独立 OS 级浏览器沙箱进程，采用持久会话 + 完整审计；SPA snapshot 与 HTTP exchange 落为证据。MCP 与外部连接器按服务器级批准、密钥白名单与离线替代隔离（见 8.3 与 16 章）。

## 21. 工程验证策略

工程验证与产品中的证据原则保持一致：测试不能只证明接口返回成功，还要证明状态推进、工具执行、人工中断、引用和恢复语义一致。验证分四层：

| 层 | 内容 | 承担的证据职责 |
| --- | --- | --- |
| 静态验证 | Python compileall、TypeScript typecheck、i18n key 检查、production build | 语法与构建 |
| 单元/契约验证 | Scope、Policy、工具 parser、Graph、Knowledge、Skills、MCP、报告、通道状态、Canary、流量、治理与恢复 | 结构语义 |
| 录制回放 | recorded provider + fake tools 验证真实 tool-loop | 不冒充模型的执行语义 |
| Kali 实机 | 真实 LiteLLM、数据栈、Ollama、MCP、原生工具、ZAP/浏览器与授权目标端到端验证 | 外部依赖与真实行为 |

性能与成本基线：上下文组装 warm 约 247ms、cold 约 7.4s（技能库/工具目录缓存与启动预热后）；看板轮询端点窗口化并启用 10s 缓存；模型调用缓存命中率目标 90%，稳定工具前缀与消息压缩是主要手段。靶场回归以“期望漏洞发现 + token/时间预算”双重判定，超出合理成本的执行按阶段拆帧定位。

除测试层外，产品内提供独立的演示/回放通道：以 `demo_mode=true` 创建的 Engagement 是演示项目（默认 `example.test`），嵌入式 Worker 对该项目强制使用录制模型回复并禁用真实工具执行，因此不产生任何真实流量、不依赖模型密钥与外部工具；时间线、任务与证据展示和真实项目一致，演示证据不进入正式报告。

Windows 验证可以证明工程结构和理论流程收口，但不能替代 Kali 工具版本、外部服务、真实模型和真实授权目标验证。完整步骤见 [Kali 部署与人工验证指南](../deployment/Kali部署与人工验证指南.md)。

## 22. 开发层架构与部署形态

前文从 Agent 产品语义描述系统；本章从工程实现视角补充开发层架构：Web 前端、控制面服务分层、数据存储方案与部署形态，并给出技术栈总表。

### 22.1 前端架构

| 组成 | 技术 | 职责 |
| --- | --- | --- |
| 应用框架 | React 19 + Vite 8 + TypeScript | 组件化单页应用，构建产物由控制面静态托管 |
| UI 组件 | Ant Design 6（卡片/表格/表单/菜单/弹窗/Statistic 等） | 管理台风格统一，不手写重复控件 |
| 数据获取 | TanStack Query + 统一 API 客户端 | 按工作区缓存、窗口聚焦刷新、请求/错误统一封装 |
| 状态与路由 | React Context + react-router 7 + workspace 导航 | 会话/任务/资产/Host/报告/设置/深测看板等产品工作区 |
| 认证门 | AuthGate + LoginPage + 路由守卫 | 未登录只允许访问登录页；服务器判定会话失效时清理本地会话并回到登录页 |
| 实时事件 | SSE / WebSocket / 轮询可切换 | 事件账本、任务状态、模型流式输出 |
| 图谱与文档 | cytoscape、react-markdown | 资产图、攻击链、ChannelGraph、Markdown 报告 |
| 本地化 | i18n 字典（zh-CN / en-US） | 界面语言即时切换 |

### 22.2 后端服务分层

| 层 | 组成 | 职责 |
| --- | --- | --- |
| 接口层 | FastAPI + Pydantic v2 | 契约校验、OpenAPI、事件流、静态资源；认证中间件与租户属主校验 |
| 控制面领域层 | Store 接口（InMemory / SQL 可切换）+ 事件溯源 | engagement/资产/审批/事件账本/Host run 的权威状态 |
| 编排层 | LangGraph 全局图 + Stage2 子图 + 嵌入式 daemon | 节点物化、调度认领、租约、图推进 |
| 执行层 | Agent Worker（LiteLLM + Tool Runtime + MCP） | 上下文装配、模型调用、工具执行、证据封装 |
| 辅助服务 | knowledge-service、skill-service、web-intel-agent | RAG/图谱、技能目录与蒸馏、资产攻击面探测 |
| 认证模块 | auth_users / auth_store / auth_backend / auth_router | 用户、令牌、角色、用户管理 API（见第 23 章） |

### 22.3 数据存储

| 数据 | 方案 | 说明 |
| --- | --- | --- |
| 控制面权威状态 | SQLite（默认，WAL）/ PostgreSQL（生产） | `runtime/state/netsec-control-plane.sqlite3`；覆盖 engagement、资产、审批、事件账本、Host run、Web 评估 |
| 图执行状态 | SQLite / PostgreSQL LangGraph checkpointer | `runtime/state/langgraph-checkpoints.sqlite3`（默认）；生产可切 PostgreSQL |
| 单 run 会话与证据 | 本地文件系统 | `artifacts/runs/<run_id>/`：`session/`（transcript、checkpoints、snapshots、context、llm-usage）、`timeline.jsonl`、`artifact-index.jsonl`、`evidence/` |
| 运行时状态 | JSON / JSONL 文件 | `runtime/state/*.json`（channel-journal、canaries、web-traffic、browser-sessions、poc-contracts、roe、stage-gates、CVE/学习等）与 `*.jsonl`（auth-audit、governance-audit、notifications-outbox）；按 engagement 键组织 |
| 配置与密钥 | JSON + 加密文件 | `runtime/config/*.json`；`runtime/secrets/*.env`（master key 加密） |
| 知识文档/向量 | PostgreSQL + pgvector（生产）/ SQLite 降级 | 文档→切片→embedding→重排；OpenSearch 提供 BM25（可选） |
| 知识图谱 | Neo4j（可选）/ SQL 权威图谱（默认降级） | LLM 抽取实体/关系，候选审核后入库 |
| 对象存储 | 本地 `knowledge/objects` 或 S3 兼容 | 原始文档与二进制 |
| 已发布 Experience Skills | 本地 `runtime/approved-skills/` | 审核发布后的程序性记忆 |
| 认证数据 | 同一控制面数据库 | `auth_users`、`auth_refresh_tokens`；`runtime/secrets/auth-secret.key` 为签名密钥 |

完整存储映射与备份范围见 17.1。

### 22.4 部署形态

单机 Kali 是目标部署形态：控制面（FastAPI + 嵌入式 Agent Worker）承担 API、静态资源、调度与维护任务；知识栈（PostgreSQL/pgvector、OpenSearch、Neo4j、TEI、Ollama）以 Docker Compose 运行；Web 通过控制面 `/app/` 提供。默认只监听回环地址，Windows 浏览器经 SSH tunnel 访问；对外绑定非回环地址时必须开启 `--auth-enabled`（fail-closed）。外部 Agent Worker 为可选部署模式，与嵌入式 worker 复用同一套 HTTP 认领/心跳/上报契约。

## 23. 用户认证与多租户隔离

### 23.1 模式开关与启动参数

| 参数/环境 | 含义 | 默认 |
| --- | --- | --- |
| `--auth-enabled` | 开启用户认证：除 `/auth/*`、`/health`、静态资源外，所有 API 要求 Bearer token | 关（开发/测试） |
| `--allow-self-registration` | 允许访客自助注册；关闭时仅 admin 创建用户 | 关 |
| `NETSEC_ADMIN_PASSWORD` | 仅首次引导使用：用户表为空时用它创建 admin；用户已存在时忽略（即使值与当前密码不同，也绝不隐式改密） | 无 |
| `--dev-default-admin-password`（或 `NETSEC_DEV_ADMIN_DEFAULT=1`） | 显式本地开发默认：首次引导创建 `admin`/`admin123`（仅回环绑定，可绕过 8 位规则）；已有用户时忽略 | 关 |
| `--reset-admin-password [新密码]` | 显式重置已有 admin 密码（仅回环绑定，最少 8 位），执行后退出，不启动服务 | 无 |
| `--host` | 绑定地址；非回环地址（0.0.0.0 等）必须配合 `--auth-enabled` | 127.0.0.1 |
| `runtime/secrets/auth-secret.key` | JWT 签名密钥，首次启动自动生成，权限 0600 | 自动生成 |

无认证模式（`auth_enabled=false`，默认开发）保留单管理员行为，不要求登录；认证模式开启后未登录不可进入任何页面/API。

### 23.2 认证机制

- 密码使用 argon2id 哈希存储，不保存明文。
- 登录签发短期 Access Token（JWT，默认 1 小时）+ 长期 Refresh Token（默认 7 天，服务端哈希存储）。
- 刷新令牌每次使用都轮换：旧令牌吊销、签发新对；登出与删除用户都会吊销对应令牌。
- 首次启动（认证模式下用户表为空）自动引导 `admin` 账户，密码优先级：`NETSEC_ADMIN_PASSWORD`（校验 8 位以上）> 显式开发默认 `admin`/`admin123`（需 `--dev-default-admin-password` 且回环绑定）> 生产模式强随机密码（仅在控制台打印一次，不落盘、不进日志，且登录后不设弱默认）。
- 已有 admin 账户绝不被隐式重置：重启、改变 `NETSEC_ADMIN_PASSWORD` 或开启开发默认都不会触碰已存在用户，只会打印“忽略”警告；忘记密码必须显式执行 `--reset-admin-password`。
- 前端 AuthGate 在加载任何产品页面前检查 `/auth/status`；服务器判定会话无效时清理本地会话并回到登录页。
- 内部服务（嵌入式 Worker daemon）使用长期系统主体 token 调用控制面，避免自调用被认证中间件拦截。

### 23.3 角色与权限

| 角色 | 权限 |
| --- | --- |
| admin | 用户管理（创建/编辑/启停/重置密码/删除）、查看全局数据、管理系统配置 |
| user | 自己的任务/资产/运行/报告/证据；共享资源（Knowledge/Skills）只读使用 |
| viewer | 只读视角（预留） |

权限在后端强制校验：用户管理 API 仅 admin；非 admin 的 engagement 链（engagement/mission/conversation/report 路径）由认证中间件做属主校验，不存在的资源按 404 返回，避免枚举。

### 23.4 多租户数据隔离

- `control_plane_engagements.owner_user_id`：admin 创建的数据 owner 为空（系统级），普通用户创建的数据 owner 为其 user_id。
- 列表查询按属主过滤：普通用户只看到自己的 engagement；admin 看到全部（含系统级）。
- 详情/子资源（资产、事件、Host run、Web 评估、Missions、Conversations、Reports、Analytics 等）统一继承父 engagement 的属主判定，认证中间件在进入 handler 前校验。
- 列表级缓存按属主分区（`owner:version` 缓存键），避免跨用户缓存串扰。
- 事件账本按 engagement 组织，不逐事件打 owner；删除用户时吊销其全部刷新令牌，其私有数据保留给 admin 审计。
- 运行时 JSON 状态（channel journal、canary、web traffic 等）按 engagement 键组织，随父资源隔离。

### 23.5 共享资源命名空间

全局 Knowledge 与 Skills 采用“全局只读 + 用户覆盖层”模型：全局库对所有人只读，用户可在自己的命名空间新增/扩展（Skills：`runtime/users/{user_id}/skills/`；Knowledge：文档 owner 分区 + 按 owner 过滤检索 + 索引分区重建），同名用户技能优先于全局。v1 不提供用户间分享；admin 管理全局库。

Skills：普通用户通过技能 API 创建/管理自己的技能，写入 `runtime/users/{user_id}/skills/`，同名覆盖全局（仅对该用户可见）；全局 `skills/` 目录对普通用户只读；Agent 上下文装配按 engagement 属主自动合并用户技能目录。

Knowledge：上传/URL 导入的文档按请求用户绑定 owner（`global` / `user:<id>`）；检索、目录列表、文档详情统一按“全局 + 自己的”过滤，admin（`global`）可见全部；索引重建可按 owner 分区；刷新保留原属主。

### 23.6 安全设计

- 未登录拦截：认证中间件 + 前端 AuthGate 双重保障。
- 密码强度：8–200 位校验；注册开关默认关闭。
- CSRF：JWT 走 `Authorization: Bearer`，不依赖 Cookie，天然免疫 CSRF。
- 审计与限速：登录失败按用户名+IP 滑动窗口限速（默认 10 次/15 分钟，可配置）；`auth.*` 事件（登录/失败/登出/注册/用户创建/更新/删除/会话吊销）写入 append-only `runtime/state/auth-audit.jsonl`，admin 通过 `GET /auth/audit` 查询；admin 可吊销任意用户全部会话。

