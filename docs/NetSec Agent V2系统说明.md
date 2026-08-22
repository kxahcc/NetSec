# NetSec Agent V2 系统说明

## 1. 系统定位

NetSec Agent V2 是一个面向授权安全测试的 Web Agent 平台。它把资产发现、Web 攻击面分析、主机漏洞验证、证据判定、报告和经验沉淀放在同一个任务体系内，由大模型负责路径决策，LangGraph 负责状态推进，工具运行时负责实际执行，Web 控制台负责配置、交互和审计。

系统处理的核心问题是：安全测试很少是一条固定命令链。一次发现会改变后续假设，工具失败可能意味着环境问题、参数错误或假设本身不成立，高风险动作还需要在具体上下文中交给用户决定。因此 V2 将测试建模为持续更新的“目标、观察、假设、动作、证据”循环，而不是预先写死的扫描流水线。它进一步把每个攻击通道的尝试历史、失败归因、证据与下一步建议持久化到模型上下文之外（ChannelTestJournal），把验证结论锚定在可独立确认的 canary 信号上，保证长任务不依赖模型记忆、恢复不依赖事件重放。

系统的主要入口是 Web UI。CLI 和部署脚本只用于环境安装、维护、回放和故障诊断。

适用场景包括：自有域名、CIDR、ASN 和 Web/API 资产的授权攻击面测试；明确 IP、端口或服务的主机阶段验证；靶场、实验网络和安全研发环境中的漏洞复现；安全知识、测试方法和成功路径的长期积累；需要人工审核、证据追溯和任务恢复的长时 Agent 工作流。

系统不用于无授权目标，也不把模型输出、公开漏洞资料或工具 banner 直接当作漏洞成立证明。

## 2. 总体架构

### 2.1 设计原则

| 关注点 | V2 的处理方式 |
| --- | --- |
| 测试推进 | 根据当前状态、观察和证据条件选择下一节点，而不是固定命令序列 |
| 长任务 | Mission、Conversation、Graph Run、Checkpoint 与通道级状态持久化 |
| 工具结果 | 统一 ToolResultEnvelope、artifact 与 Evidence 引用，长输出按需读取 |
| 漏洞结论 | 区分 attempted、candidate、validated、Command Primitive、L4 与 L5 |
| 人工介入 | Gate 绑定具体目标、动作、风险和后续节点，一次性、可审计、可恢复 |
| 上下文 | 区分会话状态、Knowledge、Skill、Observation 与 Evidence，并按来源标记 |
| 复用 | 方法沉淀为 Skill，事实进入 Knowledge，执行状态由 Checkpoint 与通道状态恢复 |
| 抗假阳性 | 双通道 Canary、结构化差分、artifact 独立复核与 PoC 契约共同约束证据升级 |
| 安全边界 | Scope、风险模式、Rules of Engagement、破坏性指数与阶段质量门在平台层强制 |

这套结构的作用是让 Agent 在每一步都能回答三个问题：当前已经知道什么、下一步为什么这样做、结论由什么证据支持。

### 2.2 Agent 运行时分层（基础层 / 编排层 / 增强层）

从 Agent 工程实现的角度，运行时分为三层：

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
        SCHED[调度/认领/租约/Worker Pool]
        GATE[人工门/中断/恢复]
        HOOK[Hooks/定时/通知]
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

| 层 | 解决什么 | 主要组件 |
| --- | --- | --- |
| 基础层 L0 | 每一次模型调用前后“状态、事件、预算、可观测性”完整 | 上下文、记忆、工具调用、压缩与预算、提示词、护栏沙箱、可观测性、错误恢复、Provider 路由、配置密钥、持久化、安全 |
| 编排层 L1 | 何时、以什么顺序调用模型与工具 | Worker ReAct 微循环、LangGraph 宏循环、调度租约、人工门、Hooks、定时任务、部署拓扑、编排模式 |
| 增强层 L2 | 让 Agent“知道什么、会什么、还能调用什么” | Skills、MCP、RAG 与知识图谱、子 Agent 与多角色、专项工具域、Playbook、评估回归、通知、项目级持久记忆 |

### 2.3 一帧完整生命周期

一次任务被拆成若干“帧”：从 LangGraph 物化一个节点，到该节点的 Agent Worker 完成一轮或多轮模型-工具交互并提交终态，再到 daemon 推进图进入下一批节点。每一帧内，系统在模型调用前后都执行确定性的动作：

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

理解这一帧有助于判断系统“卡在哪里”：图未物化、任务未被认领、上下文组装超时、模型调用超时、工具执行被门禁、契约解析失败，都会落在不同的可观测阶段，并由不同的重试/人工策略处理。逐阶段明细见白皮书第 2.2 节。

### 2.4 产品形态

Web 界面由九个主要工作区组成：

| 工作区 | 用途 |
| --- | --- |
| Agent | 创建会话和任务，查看模型消息、工具调用、观察结果、人工确认和当前状态 |
| 任务中心 | 管理全部用户任务，执行暂停、继续、Fork 和任务切换 |
| 资产 | 审核候选资产、查看关系与 Web 攻击面、准备 Host Handoff、查看通道状态 |
| Host | 查看主机阶段 L1-L5、Evidence Judge、Checkpoint、攻击链与恢复状态 |
| 深测看板 | 运行分析总览（模型/Token/成本/工具统计/失败）、Span 链路回放、探测工作台、ChannelGraph：通道状态、难度与共享 blocker、Agent 位置、结构化转向（深测入口） |
| 报告 | 测试结果 / 审计详情双标签、创建草稿、审核与发布、Report Writer 自动生成、证据跳转 |
| Knowledge | 维护文档、URL、检索索引、引用、最近索引运行和知识图谱 |
| Skills | 管理技能插件、测试经验与学习推荐，向新任务加载 Skill |
| 设置 | 配置模型、风险模式、数据后端、Embedding、MCP、工具环境、RoE、治理与自动化与运行统计 |

左侧会话列表管理 Conversation，任务中心管理 Mission。两者不是同一个对象：一个任务可以有主会话和多个 Fork 会话，一个 Engagement 可以包含多个 Stage 1 或 Host 任务。

### 2.5 系统对象

| 对象 | 说明 |
| --- | --- |
| Engagement | 一个授权项目，保存 Scope、RoE、资产、配额、任务和结果集合 |
| Mission | 用户级任务，类型为 Stage 1 或 Host |
| Conversation | 用户与 Agent 的交互分支，分为主会话和 Fork |
| Graph Run | LangGraph 的一次持久执行 |
| Runtime Task | Graph 释放给 Agent Worker 的单个工作节点 |
| Host Run | 某个 Host Mission 的底层执行记录 |
| Attack Chain | 跨主机攻击链的有序执行对象（步骤、证据继承、回滚） |
| Channel Entry | 通道级测试状态（尝试历史、归因、证据、结论、难度） |
| Action Request | 等待用户批准或拒绝的操作 |
| Evidence Reference | 指向原始观测、工具产物和判定依据的引用 |
| Report Revision | 报告实时摘要或某个持久版本 |

用户通常只需要理解 Engagement、Mission、Conversation、资产、Gate、通道状态、报告和 Skill。Graph Run、Runtime Task 和底层事件放在时间线或高级详情中。

## 3. 端到端任务模型

### 3.0 项目容器与命名

项目（Engagement，显示为 `Proj · 目标`）是唯一顶层容器：目标与授权创建的项目与 Agent 对话创建任务时自动生成的项目是同一对象。项目下派生 ASM（Stage 1）与 Host（Stage 2）任务，任务再拥有会话；Host 任务通过 `parent_mission_id` 关联其来源 ASM 任务，直接 IP 入口则无父任务。命名采用「身份行 + 可选可读名」：`Proj · 目标` / `ASM · 目标` / `Host · 目标` / `前缀 · 分支 N · 目标`；eng_id/mission_id 为内部标识。

### 3.1 核心工作流

```text
授权目标
  -> Agent 理解需求并提出计划（execution_steps）
  -> 用户确认 Scope、风险模式和任务配置
  -> Stage 1 资产发现与归属分析
  -> 范围内候选默认自动批准（可关闭自动批准后逐个审核）
  -> Web/API 攻击面评估与安全验证
  -> Stage 1 覆盖摘要与攻击路径
  -> 选择目标并创建 Host Handoff（Web 通道或直接 IP/服务）
  -> Host Agent 执行通道验证与 L1-L5 proof-loop
  -> Evidence Judge + 独立复核判定证据等级
  -> 报告草稿、审核和最终版
  -> 成功路径沉淀为 Experience Skill，失败归因沉淀为学习推荐
```

明确 IP、IP:port 或服务可以直接创建 Host 任务，不强制先经过域名资产发现。URL/域名/Web 资产进入 Host 阶段时由 Agent 自动判定入口：Web 资产先走 Web 攻击通道主线，纯 IP/服务走 Host 端口主线；本机靶场这类“IP 索引的网页服务”（如 `http://192.168.x.x:port`）同样按 URL 资产判定，先走 Web 分支，其端口面由 Host 分支复核。系统仍会建立 ScopePolicySnapshot 与 Rules of Engagement，限制工具只能作用于用户批准的目标。

这条流程不是只能向前运行的固定管线。证据不足时可以回到验证节点，工具失败时可以进入 Reflection，通道难度过高时 Planner 会换工具、换方法或放弃低价值分支，用户可以暂停、恢复或从 Checkpoint 创建 Fork；报告和 Skill 从同一组持久状态和引用中产生。

### 3.2 两阶段任务模型

两阶段不是“两个页面”，而是两个证据与风险边界：Stage 1 回答“哪些对象属于授权范围、哪些入口值得继续”，Stage 2 回答“明确目标上的假设能否被现场证据证明”。进入 Stage 2 的路径由资产形态自动判定：

```mermaid
flowchart LR
    subgraph S1["Stage 1 资产攻击面识别"]
        A["Scope 确认"] --> B["资产发现"]
        B --> C["资产审核"]
        C --> D["Web 攻击面"]
        D --> E["证据摘要"]
        E --> F["Host 交接"]
    end

    subgraph S2["Stage 2 深测"]
        F --> G{"入口形态"}
        G --> H1["Web 攻击通道"]
        H1 --> H2["URL/Web入口：评审、存在性、访问与注入"]
        G --> I1["Host 端口主线"]
        I1 --> I2["IP/服务入口：L1 回扫、假设、验证"]
        
        H2 --> J["汇合：PoC 策略、高危门、命令原语、L4/L5"]
        I2 --> J
        H2 --> N["无存活通道"]
        N --> I2
    end

    J --> K["证据评审、报告、经验沉淀"]
```

### 3.3 Stage 1：资产攻击面识别

Stage 1 处理域名、URL、CIDR、ASN 和 Web/API 入口，按以下路线推进：

| 步骤 | 主要工作 | 输出 |
| --- | --- | --- |
| 意图与边界 | 规范化用户输入，建立授权边界 | Scope 候选与配额 |
| 被动发现 | 子域、DNS、ASN、证书和公开信息 | 候选资产与来源 |
| 边界判断 | CDN、WAF、共享基础设施、第三方 SaaS | 归属结论 |
| 攻击面评估 | Web 服务、技术栈、路径、API、管理/登录入口 | 覆盖状态与候选发现 |
| 通道假设 | 表单/查询参数/JSON·XML/上传端点 → `channel_type/url/param/method` | SQLi、XSS、命令注入、SSTI、路径遍历、XXE、SSRF、开放重定向、上传等候选 |
| 安全验证 | 低影响验证与候选整理 | 逐通道验证计划 |
| 攻击路径 | 资产/服务/技术栈/WAF/CDN 综合关联 | 结构化攻击链假设 |
| 关系记录 | 资产关系图、来源与置信度 | 资产图同步 Neo4j |

发现的资产默认是 candidate。默认部署会按 intake 已确认的 Scope 自动批准范围内候选（子域、URL、由其解析出的 IP 和服务），范围外候选自动拒绝；只有显式关闭自动批准（`auto_approve_candidates=false`）时才出现逐个人工审核门禁。无论哪种方式，主动探测和 Host Handoff 都只作用于已批准资产。

Stage 1 会继续产出四层分析产物：资产覆盖状态（uncovered/probing/live/waf_blocked/no_response/assessed）、关联簇（同 IP/同技术栈/WAF 前置/暴露面）、逐通道验证计划（工具 + 门禁 + 命令模板）、LLM 攻击路径假设（链路、依据、优先级、置信度、验证序列）。这些产物与资产图同步到 Neo4j，并随 PentestHandoff 进入 Stage 2。

### 3.4 Stage 2：Host 深测

Stage 2 按入口分两支，最终在服务器侧汇合：

| 阶段 | 含义 |
| --- | --- |
| L1' 通道评审 | 把 Stage 1 交接的每个攻击通道物化为验证工作单，缺失任一通道即契约失败 |
| L2' 存在性验证 | 验证通道“存在”：URL/参数可达、响应有差异、nuclei-safe/ffuf 命中入口 |
| L3' 访问/注入验证 | 越权、敏感数据、注入、认证逻辑的请求对与对象替换验证 |
| L1 | 复核端口、服务、协议和可达性 |
| L2 | 建立漏洞假设和验证顺序 |
| L3 | 完成低影响、安全验证 |
| PoC Strategy | 选择验证工具、模块、脚本或自定义探针，绑定 PoC 契约与成功判据 |
| Command Primitive | 证明目标侧命令、会话、回读或回调能力 |
| L4 | 验证稳定控制能力和目标侧反馈 |
| L5 | 在授权范围内验证有界影响 |

每个层级都需要相应 Evidence。模型可以决定工具和验证路径，但不能绕过 Scope、风险模式、Human Gate、Rules of Engagement、Evidence Judge 与独立复核。

Host Mission 按单个批准目标隔离，使服务观察、漏洞假设、工具产物和高风险 Gate 都能绑定到同一证据命名空间。Stage 1 与 Stage 2 通过版本化 Handoff 传递上下文，而不是共享一段无法核验的聊天摘要。

## 4. 基础层：模型、上下文与工具运行时

### 4.1 模型路由与角色模型

| 角色 | 主要职责 |
| --- | --- |
| Supervisor | 理解用户目标、编排任务、选择阶段和处理跨阶段决策，承担 Planner 子角色 |
| Web Asset Intelligence | 资产发现、边界判断和 Web Surface 分析 |
| Host Pentest | 主机服务验证、漏洞假设和 L1-L5 proof-loop |
| Knowledge | Query Rewrite、知识检索和图谱候选提取 |
| Evidence Judge | 判断 attempted、candidate、validated、Command Primitive、L4 和 L5 |
| Skill Distiller | 从成功任务提取可复用测试经验 |
| Skill Reviewer | 辅助检查 Skill 的证据、脱敏、适用条件和发布质量 |
| Report Writer | 基于证据 Dossier 与报告 schema 生成成熟的测试结果报告与过程审计报告；LLM 撰写，证据校验防编造 |

所有角色可以继承默认模型，也可以在 Web 中配置独立 provider、模型和高级参数。模型调用统一经过 LiteLLM 路由。

模型调用统一经过 LiteLLM 路由；Web 模型选择器与计价目录同步（仅暴露在售模型），价格以 LiteLLM 随包价目表为主，本地目录兜底，退役模型进入归档只用于历史成本归因。角色模型可在“设置 > 模型”中按角色覆盖。
### 4.2 上下文装配与记忆

每一帧调用前，Worker 按来源分层装配上下文：会话状态、Knowledge、Skill、Observation 与 Evidence 各自带来源标记，工具目录以稳定前缀排列保证前缀缓存命中；长工具输出默认折叠为摘要与 artifact 引用，按需读取，避免把原始日志塞进每一次调用。

记忆体系区分感知 / 工作 / 长期三类：当前任务的滚动摘要与事件账本、跨任务的项目记忆（Web 可编辑）、以及成功路径沉淀的 Experience Skill。压缩有降级链（摘要 → 截断 → 丢弃低优先级），上下文组装超预算时不会无限膨胀。详细机制与降级表见白皮书第 12 章。
### 4.3 工具体系

系统把工具分为四层：内置 Agent 工具（Knowledge、Skill、资源读取、联网访问、工具发现、通道状态、PoC、治理与情报工具）；原生适配器（`configs/tool-registry.yaml` 中的结构化 Tool contract，当前 130+ 契约）；Kali 二进制（nmap、nuclei、rustscan、fscan、Metasploit、ZAP 等）；外部 MCP（独立服务器发现的工具，服务器级批准后整体可用）。

工具结果统一进入 ToolResultEnvelope：摘要、关键事实、结构化字段、Evidence 引用与 artifact URI 进入上下文，长输出保存为 artifact 按需读取。工具执行前由 PolicyEngine 与 RoE 双重校验；只读工具同轮可并行执行，写/门禁工具保持串行。Host 阶段所有节点共享 固定公共工具稳定前缀（harness、Knowledge、Skills、Interaction、CVE 情报），阶段专用工具按序追加，保证 Provider 前缀缓存不因节点切换失效；核心编排/skill/交互/攻击链/身份工具在模型可见目录中强制保留，不受工具上限截断。

除扫描器外，系统还提供自建测试工具面：语义化流量 harness（Repeater 请求编辑重放、Intruder 差分模糊测试）、挑战感知浏览器会话与 SPA 快照、PoC 契约注册与验证、Canary 生命周期、时序盲注/布尔差分判据、OOB 回调验证、JWT/反序列化构造助手。

| 能力组 | 代表工具 |
| --- | --- |
| 发现/端口/Web 枚举 | nmap、rustscan、fscan、httpx、whatweb、ffuf、gobuster、katana |
| 漏洞验证 | nuclei、`sqlmap_safe_probe`、wpscan、searchsploit |
| TLS 与边界 | `tlsx_probe`、`cdncheck_probe` |
| Web 流量 harness | `http_replay`、`http_intruder` |
| 参数与内容发现 | `arjun_parameter_discovery`、`wfuzz_parameter_fuzz`、`cewl_wordlist` |
| 浏览器与 SPA | `browser_verify`、`browser_challenge_solve`、`browser_session_*`、`spa_snapshot_*` |
| PoC 与 Canary | `poc_contract_*`、`interaction_start/poll` |
| 情报 | `cve_lookup` |
| 攻击链与治理 | `attack_chain_*`、`action_*`、`roe_check` |
| 构造助手与 Token | `jwt_tool_analyze`、`ysoserial_generate`、`phpggc_generate` |
| 服务审计 | `ssh_audit_scan` |
| Metasploit / Burp / 内网 | `metasploit_*`、`burp_*`、smbclient、netexec、hydra、`impacket_*`、`smbmap_share_enum` |
| DNS 枚举 | `dnsrecon_enum`、`dnsx_probe` |
| 词库 | SecLists、`cewl_wordlist` |
| ZAP / API 契约 | `zap_*`、`api_contract_import/list/plan` |
| 自建工具面 | `payload_generate`、`secret_scan_run`、`proxy_session_*`（mitmdump 抓包 / socat 转发） |

### 4.4 OOB 回调服务与通用 payload

- 内置 OOB 回调服务随控制面启动：HTTP（19090）用于 SSRF/XXE/盲 XSS/命令注入出网，LDAP（1389）用于 JNDI/Log4Shell/Fastjson/WebLogic JNDI 回调，DNS（53，可选）用于 DNS-only 回连；`interaction_start` 返回 `callback_url` / `ldap_callback_url` / DNS 域，Agent 按漏洞类自主选择并构造 payload，`interaction_poll` 以 token 匹配取回回调证据。
## 5. 编排层：任务推进、协作与控制

### 5.1 角色与动态子 Agent

在固定角色之上，系统提供动态子 Agent 协作：Supervisor 或其他 Agent 可以通过 `agent_spawn` 创建带父任务血缘的子 Agent（可引用系统级专家 Profile，如子域发现、Web 攻击面探测、SQLi/XSS 通道验证、访问控制验证、访问策略研究、证据复核、知识深挖）。每个子 Agent 创建时获得独立证据命名空间（`subagent:<agent_id>`）、结构化父上下文（任务书 / Scope / 风险模式 / 父级已知事实 / 不要重复事项 / 结果去向 / 必要引用）与独立预算（单次与总轮次、Token、墙钟、工具墙钟、TTL），同时继承父级授权范围与风险模式；`agent_send_message` 负责结构化消息投递并可中断正在执行的模型调用，`agent_wait` 在等待时释放租约且不消耗模型轮次，`agent_finish` 先通过 Profile 完成契约（`result_schema`）与证据命名空间校验，再把结构化完成报告投递给父 Agent，`agent_stop` 支持级联停止。同一 Engagement 默认启用 4 个并行 Worker（可配置），LangGraph 图推进仍保持串行。

子 Agent 生命周期有平台兜底：预算耗尽或 watchdog 超时置为失败并生成结构化失败报告投递父级，而不是静默重试。父级验收证据时按子 Agent id 记账并产生 `agent_graph.evidence_accepted` 审计事件，多个子 Agent 并发完成不会互相覆盖。并行状态的一致性由平台自动检查：悬空 Agent、消息投递到未注册对象、长期无消息的“饿死”Agent 都会在一致性报告中暴露，帮助在结果被信任前发现协作缺陷。

`agent_spawn(profile=...)` 可引用 8 个内置专家 Profile：subdomain_recon（被动子域发现）、web_surface_prober（Web 攻击面探测）、sql_injection_validator（SQLi 通道验证）、xss_validator（XSS 验证）、evidence_reviewer（证据复核）、knowledge_deep_dive（知识深挖）、access_strategy_researcher（登录墙/验证墙访问策略）、web_access_control_validator（IDOR/越权/敏感数据验证）。每个 Profile 绑定模型角色、worker 契约、工具集、轮次上限，并可选绑定完成契约（`result_schema`，agent_finish 时强制校验）与独立预算（轮次/Token/墙钟/TTL）；子 Agent 证据写入自己的命名空间，父级按子 Agent id 验收合并并产生 `agent_graph.evidence_accepted` 审计事件。可在“设置 > 子 Agent”停用、调整或恢复默认。
### 5.2 有界编排者：Run Agent（Stage 2）

“有界编排者 = Run Agent”不是把 Supervisor 合并掉，而是把 Stage 2 的执行权从“全局调度”拆到“每个 Host Run 一个持久推进者”：

- **Supervisor** 仍是可配置的模型角色，负责 Stage 1 的任务调度与汇总、跨阶段决策；它不直接推进 Stage 2 节点。
- **Run Agent** 是 Stage 2 的执行编排机制（不是可配置的模型角色）：每个 Host Run 有一个持久 Run Agent 任务（`host_stage_run_agent`），持有该 Run 的 checkpoint、租约与滚动上下文，串行推进自己的节点（bootstrap → Web 分支/端口主线 → PoC → 证据评审 → 报告恢复）；不同 Run 之间并行，同一 Run 内严格串行。节点任务只是 UI 投影，不再参与 claim。
- **Evidence Judge** 保持独立裁判，不并入 Run Agent 的自我汇总。
- 前端 Host 页在运行阶段展示 Run Agent 状态卡（当前节点 / 状态 / 租约 / 心跳 / 轮次 / 证据数）；设置→模型的角色列表不包含 Run Agent，因为它不是模型角色。
### 5.3 风险模式与授权边界

系统只保留三种产品风险模式：

| 模式 | 行为 |
| --- | --- |
| `safe_mode` | 只执行低风险、低影响操作；高风险动作不执行 |
| `manual_review` | 模型可以提出全部能力，高风险动作必须由用户审核 |
| `open_mode` | Scope 内允许模型自行决定全部行为，保留审计和证据判定 |

模式不会删除模型可见的工具能力。工具是否执行由目标范围、动态风险、当前模式、一次性 Gate 和 Rules of Engagement 共同决定。

Rules of Engagement（RoE）为真实目标绑定持久授权：范围根与拒绝模式、允许的 HTTP 方法、破坏性等级上限（0–4）、是否允许认证测试/Canary/OOB 回调、时间窗与备注。任何动作在平台层先做 RoE 校验，越界动作直接拒绝；没有 RoE 时自动使用保守默认（仅读/扫描、不允许认证与回调）。动作治理层同时对每个工具调用计算破坏性指数，写操作登记补偿动作，执行与回滚全程审计。

### 5.4 恢复、分支与通道状态

- Pause 停止任务继续领取新节点；Continue 从当前 Graph 状态继续。
- Checkpoint 保存可恢复位置；Resume 恢复同一任务；Fork 从持久 Checkpoint 创建并存 Conversation 分支。
- 控制面重启后从 PostgreSQL 或 SQLite 恢复任务、LangGraph 状态、Agent 协作图与通道状态。
- 可自愈的失败（输出契约、知识/技能、证据缺口、普通运行时重试）由平台有界自动重试；只有重试预算耗尽或真正需要操作者权限时才出现人工修复卡片。
- 通道级状态（ChannelTestJournal）让暂停、失败重试或分支后系统能准确恢复“每个通道试过什么、卡在哪、证据是什么、下一步做什么”，不依赖模型记忆或事件回放。

Checkpoint 用于恢复同一个任务，Skill 用于在新任务中复用经验，两者语义不同。


Web 端“目标与授权”页面把目标、风险模式、RoE、Benchmark 模式与证明通道合并为项目化入口：创建项目后生成 `Proj · 目标` 统一命名，URL 目标自动归一化、摄入为已批准资产并启动 Stage 1；项目在任务中心、报告与探测看板间共享，可通过任务切换器跨页面切换。项目支持“使用此项目 / 打开任务中心 / 重命名 / 删除”。

证明通道、Benchmark 模式与 RoE 授权约束对普通用户同样开放（自己的项目自行授权），所有变更写入事件审计；全局基线与系统级治理仍为管理员专属。
## 6. 增强层：知识、技能、情报与证据

### 6.1 知识类能力分工

- **确定性基线（CVE 等本地表）**：本质是本地缓存/加速器——覆盖常见高频组件，保证离线、零成本、可审计；它不构成能力上限，全量与未知覆盖由外部情报源（MCP CVE）与 Agent 通用验证原语承担。
- **通用漏洞验证原语**：工具（curl/sqlmap/ffuf/nuclei/浏览器）、`payload_generate`（按漏洞类生成 SQLi/XSS/命令注入/SSTI/路径穿越/XXE/SSRF/上传/IDOR/JWT payload 集）、OOB 回调服务（HTTP/LDAP/DNS）与交互通道。这些原语与漏洞种类解耦，使系统能对未知/未收录漏洞自行探索、构造 payload 并验证，而不是依赖预置清单。

| 能力 | 回答的问题 | 典型内容 | 是否直接产生目标证据 |
| --- | --- | --- | --- |
| Knowledge | “关于这个技术或现象，已有事实是什么？” | 文档、标准、CVE 背景、历史研究、实体关系 | 否 |
| Skills | “遇到这类问题，应该怎样检查和验证？” | 测试步骤、判断条件、失败边界、成功经验 | 否 |
| MCP | “当前系统之外，还有哪些可调用能力？” | 外部搜索、情报、专用服务或组织内部工具 | 取决于工具，公共资料默认否 |
| Tool Runtime | “现在对批准目标实际执行什么？” | Kali 工具、内部适配器、流量/浏览器/PoC 工具、脚本和目标侧操作 | 可以，需绑定目标和观察结果 |

它们在一次 Agent 决策中的协作关系通常是：当前任务状态与现场 Observation → 检索 Knowledge 补充背景和候选解释 → 搜索或加载 Skill 获得验证方法 → 从原生 Tool 或已批准 MCP 服务器的工具目录中选择执行能力 → 产生新的 Observation 与 artifact → Evidence Judge 与独立复核校准结论 → 成功路径可沉淀为 Experience Skill。

Knowledge 不代替现场验证，Skill 不携带旧任务证据，MCP 不绕过 Tool Policy。三者共同扩展 Agent 的认知、方法和能力，但最终结论仍由当前任务的 Observation 与 Evidence 决定。

### 6.2 Knowledge 与知识图谱

推荐的 Kali 数据栈为：PostgreSQL（权威数据）、pgvector（`bge-m3` 1024 维向量）、OpenSearch（BM25 文本检索）、Neo4j（审核通过的实体关系图投影）、对象存储（原始文件）、Hugging Face TEI（`BAAI/bge-reranker-v2-m3` 重排）。

Knowledge 支持文件上传、URL 抓取、自动刷新、停用、回滚、重新索引和引用验证。检索组合 BM25、pgvector、元数据与图谱通道，RRF 融合后由 TEI 对有限候选重排；查询嵌入带缓存并按 provider 熔断，慢后端自动降级，不让检索拖住上下文组装。知识库检索可按任务整体关闭以提速。

Knowledge 被标记为 `source=knowledge`、`evidence_eligible=false`，只能辅助推理；工具现场结果标记为 `source=observation`，才能作为目标证据。CVE 情报由内置精选表与 `cve` MCP（VulnCheck/AttackerKB）按需补充，配合指纹形成候选假设，不自动升级为现场观察证据。

检索技术路线：受约束查询 → Query Rewrite → 多通道并行（OpenSearch BM25 / pgvector HNSW / PostgreSQL 元数据 / Neo4j 有界扩展）→ RRF 融合 → TEI 重排有限候选 → 带 citation 输出；嵌入后端熔断时直接降级 BM25，重排不可用时回退确定性 RRF 顺序。摄取技术路线：原始对象版本化 → 解析清洗 → 文档感知切分 → PostgreSQL 权威事务 → pgvector/OpenSearch 投影 → 图谱候选提取 → 人工确认 → Neo4j。详细路线与降级表见白皮书第 14 章。

### 6.3 Skills 与学习闭环

系统维护两类 Skill：技能插件（用户创建、外部下载、精选包）与测试经验（成功任务自动沉淀，审核后发布）。普通插件放在 `skills/<name>/SKILL.md`，无需维护总索引；大型集合可携带 `index.json`。

精选实战 Skill 包括：`waf-challenge-bypass`（瑞数/Cloudflare/Akamai 等反爬挑战）、`captcha-challenge-handling`（验证码/2FA/OTP 验证墙）、`credential-leak-search`（GitHub/OSINT 公开凭据泄露检索与单次受控登录）、`spa-js-surface-mapping`（JS 重型/SPA 页面网络面与 API 端点挖掘）、`exposed-source-and-config-discovery`（.git/.env/备份/Swagger/Actuator 泄露）、`file-upload-validation`（上传通道校验探测）、`web-request-crafting`（请求构造与重放）等。

系统会在 Stage 1 覆盖与候选发现后自动把对应攻击 Skill 作为强制内容注入执行上下文（例如 WAF 拦截注入 `waf-challenge-bypass`、上传信号注入 `file-upload-validation`、SPA 信号注入 `spa-js-surface-mapping`），而不是等待模型自行搜索。通道失败归因（dominant failure mode）跨通道聚合后生成学习推荐，推荐带证据引用并可排队进入蒸馏管线生成 Skill 草稿，审核后入库。

Skill 使用路线：目录/索引发现 → 轻量元数据（name/description/tags）→ `skill_search` 搜索候选 → `skill_load` 按需读取单个正文 → 注入上下文使用 → `skill_unload` 释放；另一条路径是系统强制注入（命中规则时直接带正文）。测试经验路线：成功任务沉淀 → 审核（脱敏/证据/适用条件）→ 发布 → 新任务开始前显式加载。

增强路径是一条显式闭环：

```mermaid
flowchart LR
    A["工具执行与观察"] --> B["证据与归因"]
    B --> C["经验/情报沉淀"]
    C --> D["Skills / CVE / Payload 基线"]
    D --> A
```

工具执行产生观察与证据；通道失败归因跨通道聚合为学习推荐；confirmed 通道验证沉淀 payload 候选；指纹命中的新 CVE 映射沉淀为情报候选；审核通过后进入确定性基线，下一次同类任务离线即可命中。系统因此“测得越多越强”，无需为每个新组件追加专用规则。
### 6.4 MCP

MCP 用于接入系统外部的工具服务。默认 Kali 配置准备 GitHub Security、CVE 和 OSINT 三个 stdio 连接器，接入与治理路线：

| 步骤 | 动作 | 说明 |
| --- | --- | --- |
| 1 | 服务器配置 | stdio 命令或 HTTP 地址，保存密钥白名单 |
| 2 | 只读 probe | 仅 `initialize` 与 `tools/list`，不执行工具 |
| 3 | 目录原子刷新 | 保存完整工具目录与 Schema |
| 4 | 用户审核 | 服务器来源、启动方式、完整能力目录 |
| 5 | 批准与启用 | 当前及以后发现的工具整体可用 |

每个 MCP 子进程只接收该连接器允许的密钥，模型 API Key 不会被透传。MCP 返回的公开情报按 Knowledge 处理，不能自动升级为目标观察证据。

### 6.5 情报自维护：CVE 与 payload 基线

- `payload_generate` 按漏洞类（SQLi/XSS/command/SSTI/traversal/XXE/SSRF/redirect/upload/IDOR/JWT）生成有界、带编码的 payload 集，供 Agent 在攻击通道上组合测试，不依赖具体 CVE 条目；payload 基线为数据文件（`configs/payload-library.json`，唯一权威源，代码无内嵌副本）。Agent 的 confirmed 通道验证若记录了实际 payload，worker 会自动沉淀为学习候选（`runtime/state/payload-learned.json`），admin 也可在“设置 > 情报治理”手动提交；批准后固化进基线——系统测得越多越强，无需手写维护。
- 指纹→CVE 闭环中的本地基线（`configs/cve-curated.json`，唯一权威源，代码无内嵌副本）是缓存/加速层：外部查询命中的新映射自动沉淀为学习候选（`runtime/state/cve-learned.json`），admin 在“设置 > 情报治理”审核后并入基线，系统随使用自维护。
### 6.6 证据、验证与报告

系统区分以下状态：计划调用不等于工具已执行；工具执行不等于漏洞成立；banner、版本或 CVE 匹配只形成候选；check、目标回读、会话、回调和 before/after 观测对应不同证据等级；Knowledge citation 不能代替目标观测。

验证采用三层独立机制：

| 机制 | 规则 | 失败处理 |
| --- | --- | --- |
| 双通道 Canary | ≥2 个独立通道（响应/存储/错误页/日志）或 OOB 回调命中才 confirmed | 单通道命中只作强候选；过期/撤销不再参与 |
| Evidence Judge 独立复核 | accepted 判定通过 artifact 复核（sha256+可读性）与 canary confirmed 校验，可选结构化差分 | 自动降级 needs_evidence 并记录原因 |
| PoC 契约 | 声明输入与成功判据（canary/状态码/正则/长度/OOB），判据命中才升级 | 未命中保持候选，不进入报告 |

报告由专门的 **Report Writer 角色（报告生成 Agent）** 生成：Host 终态且证据同步后，系统自动将 `report_writer` 任务加入编排，daemon 认领执行。报告生成 Agent 接收受控的「证据 Dossier」（结构化 findings 与逐条证据素材、证据索引、工具与成本统计、阶段时间线，不塞入全量事件），依据报告 schema 分两次由 LLM 完整生成（结果报告一次、审计报告一次）：**测试结果报告**（执行摘要、范围与授权、逐条漏洞发现含风险/CWE/影响/PoC/复现步骤/测试方式/证据引用/修复建议、Benchmark/CTF 判定反馈、修复建议汇总；已验证漏洞与候选观察分组，避免假设与结论混排）与**过程审计报告**（过程概述、阶段时间线含关键里程碑、模型调用/Token/缓存/耗时、工具调用统计、证据与产物、Host run 记录、Agent 动作与审计事件）。生成结果经证据校验器校验（证据引用必须存在于索引、风险枚举、无编造即留空），校验失败有界重试，最终回退确定性模板。

结果报告与审计报告分别落在独立的 document 族（`results` / `audit`），各自走 `live_summary -> draft -> in_review -> final -> superseded` 生命周期；报告页用「测试报告 / 审计详情」两个标签页分别展示与审核发布。实时摘要随执行更新；阶段完成时系统先固化确定性草稿，Report Writer 再基于最终证据生成成熟草稿，人工审核后定稿，final 冻结 source 快照。

报告分三级：ASM 任务报告、Host 任务报告、项目汇总报告；每一级均拆「测试结果报告」与「过程审计报告」两形态。测试结果报告只包含漏洞结果与修复建议，不包含系统开发/测试过程内容；过程审计报告只包含执行、成本、工具与证据，两者由同一证据体系派生，保持可追溯一致。报告页 live 报告带签名缓存（约 10s），events 接口支持类型过滤；已生成的持久草稿直接返回，不重复重建 live 报告，保证切换与加载即时性。
### 6.7 系统侧确定性能力探针

部分漏洞类的证明方式明确但高度依赖模型当轮执行质量（弱会话顺序性、DOM XSS 浏览器执行、安装/配置页未授权可达）。系统提供**系统侧确定性探针执行器**（`capability_probe_executor`）：

- 规格驱动：每类一条 `CLASS_PROBE_SPECS`（探针模板/VERDICT 标记/原始信号/类别/CWE/风险）；实验室模块路径别名（如 `weak_id`）与默认凭据外置于 `configs/lab-module-profiles.yaml`，新增能力=新增数据，不改核心代码。
- 有界执行：setup/install 未授权（未认证 200 + 安装/重置表单）、弱会话（认证会话生成 ≥5 次、Set-Cookie 顺序单调）、DOM XSS（真实 fragment 载荷 + 浏览器执行判定）；优先复用运行期 cookie jar，回退实验室默认凭据登录。
- 证据与报告：探针以标准 tool-envelope + EvidenceReference 落库，确定性完成层确认后自动进入报告与证据浏览器；Host 终态报告生成前自动执行（按 run 幂等），也可 `POST /host-runs/{run_id}:run-capability-probes` 手动复验。
- 浏览器验证工具支持 Netscape curl jar（含 `#HttpOnly_`）与 JSON script（含双编码与 `{action:...}` 简写）；DOM XSS 载荷以真实 location fragment 注入，保证 sink 实际执行。

## 7. 关键设计亮点

| 亮点 | 一句话说明 | 详细位置 |
| --- | --- | --- |
| 双通道 Canary | 同一测试锚点值至少在两个独立位置（响应/存储/错误页/日志）或外部回调命中才算 confirmed，单通道只算强候选 | 6.6 验证机制表 |
| Evidence Judge 独立复核 | 与执行 Agent 分离的裁判，accepted 需通过 artifact 复核（sha256 + 可读性）与 canary confirmed 校验 | 6.6 验证机制表 |
| PoC 契约 | 每个 PoC 绑定输入与成功判据（canary/状态码/正则/长度/OOB），判据命中才升级，未命中不进报告 | 6.6 验证机制表 |
| OOB 出网回调 | HTTP/LDAP/DNS 三种回调随控制面启动，盲注/SSRF/XXE/JNDI 等“看不到响应”的场景可自主取回证据 | 4.4 |
| ChannelGraph 深测看板 | 通道、攻击链与 Agent 位置投影为一张图，支持结构化转向指令、共享 blocker 汇总与运行统计 | 用户手册普通用户部分“深测看板” |
| 有界自动重试与人工门 | 输出契约、证据缺口等可自愈失败有界重试；operator 门与预算耗尽永不自动重试，停在人工修复卡片 | 5.4 |
| 有界编排者（Run Agent） | Stage 2 每个 Host Run 一个持久推进者，同 Run 串行、Run 间并行，Evidence Judge 独立 | 5.2 |

## 8. 产品形态、配置与部署

### 8.1 配置与部署

- 一键 URL 摄入：创建 Engagement 时 `root_urls` 直接给出授权 URL，系统归一化入范围、ingest 并批准为 URL 资产，后台自动启动 Stage1 Web 评估（无需手动 ingest+approve+probe）。
- CVE 基线：`configs/cve-curated.json`（确定性基线）+ `runtime/state/cve-learned.json`（自动学习候选）；admin 通过 `GET /cve-intel/learned` 与 `:approve` / `:reject` 审核。
- 模型计价：`configs/model-pricing.json` 中显式给出的价格是权威值（运营者审定、优先于任何兜底）；LiteLLM 随包价目表（`LITELLM_LOCAL_MODEL_COST_MAP=true` 离线使用，升级 litellm 可同步内置价目）仅为未显式定价的模型提供兜底；`runtime/config/model-pricing.json` 支持深合并覆盖。Web 模型选择器与计价目录同步（仅暴露在售模型，常见模型可选手填兼容）。
- 策略数据外化：`configs/tool-policy.yaml`（工具优先序/节点禁用前缀/工具提示）、`configs/model-hints.yaml`（节点 fast/strong 模型提示）、`configs/skill-family-rules.yaml`（Skill 推荐规则）、`configs/stage-gates.yaml`（阶段质量门）均为数据文件，代码不再携带内嵌副本，环境变量可覆盖路径。
- OOB 回调服务部署参数：`--interaction-callback-host`（默认 127.0.0.1，跨主机设 0.0.0.0）、`--interaction-callback-public-url`（目标可达地址）、`--interaction-callback-ldap-port`（默认 1389）；生产模板 `deploy/scripts/kali/start-control-plane.sh`。
- 其余模型路由、MCP、认证、运行时状态等见部署指南。

产品默认值位于 `configs/runtime.defaults.yaml`，工具契约位于 `configs/tool-registry.yaml`。Web 保存的非秘密配置进入 `runtime/config`，密钥进入 `runtime/secrets`，运行时状态（通道状态、Canary、流量、浏览器会话、PoC 契约、动作治理、CVE 情报、阶段门、RoE、遥测、学习推荐、子 Agent 一致性、SPA 快照）进入 `runtime/state`。

设置中心按层次管理运行时配置：模型与角色模型路由决定“用哪个模型思考”；子 Agent 专家 Profile 决定 `agent_spawn` 可引用的专家、工具集与轮次上限；Agent 运行时上限（并行子 Agent 数、任务/轮次预算）由嵌入式 Worker 每次轮询读取，保存后即时生效；MCP 连接器在设置页探测、批准并启用；RoE 为真实目标绑定授权边界。

设置中心还提供“治理与自动化”面板：Hooks（before/after tool、pause、resume）CRUD 与派发审计；定时任务（rescan/report）与立即检查；通知规则与 Outbox（SSE 订阅 + 桌面通知）；密钥加密存储与轮换；数据保留与自动清理（默认 dry-run）；配置变更自动快照与回滚；本地 OpenAI 兼容模型端点自动发现。Web 的 viewer 只读与 admin 治理分级由认证与授权中间件控制。

Windows 用于开发和静态验证，Kali 用于真实模型、数据库、MCP 和安全工具验证。完整安装步骤见 [Kali部署与人工验证指南](./Kali部署与人工验证指南.md)。

### 8.2 演示模式

Scope 页面提供“演示模式（回放，无真实流量）”入口，创建 `demo_mode=true` 的演示项目（默认 `example.test`）。演示项目的模型使用录制回复（`configs/replay/demo-full-flow.json`），工具执行被禁用，流程展示与真实项目一致但不产生真实流量、不消耗模型密钥；演示项目与真实项目隔离，演示证据不进入正式报告。

### 8.3 认证与多租户

控制面支持 `--auth-enabled` 开关：开启后未登录无法进入页面与 API，用户数据按属主隔离（任务/资产/运行/报告/证据），admin 可审计全局，viewer 只读，admin 专属治理端点与用户管理。admin 只在首次引导（用户表为空）时由 `NETSEC_ADMIN_PASSWORD` 或开发默认密码创建，已有用户不会被重启或环境变量隐式改密；忘记密码通过 `python -m netsec_control_plane --reset-admin-password` 在回环环境显式重置。多租户采用“全局只读 + 用户覆盖层”：知识库、Skills 等共享能力所有用户可见，用户可新增自己的命名空间内容而不污染全局基线。详细机制见白皮书第 23 章与《用户使用手册》管理员部分。

- 目标与授权项目入口：创建项目（项目名 + 目标 + RoE + 风险模式 + Benchmark/证明通道）生成 `Proj · 目标` 命名，URL 目标一键摄入并自动启动 Stage1；项目在任务中心、报告与探测看板统一可见，支持重命名与删除。
## 9. 相关文档

- [系统设计白皮书](./NetSec%20Agent%20V2系统设计白皮书.md)（设计原理、成熟基准与逐组件论证）
- [用户使用手册](./NetSec%20Agent%20V2用户使用手册.md)（按用户身份分区的操作说明）
- [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)（安装、启动、升级与人工验证）

