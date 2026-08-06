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
| 一次测试从输入到报告的完整路线 | 第 4 章 两阶段测试模型、第 10 章 编排与协作 |
| 通道状态与难度信号如何驱动规划 | 第 5 章 通道级测试状态与难度感知 |
| 漏洞结论凭什么成立、如何防假阳性 | 第 6 章 验证与证据体系 |
| 系统到底有哪些工具、如何执行与治理 | 第 8 章 情报与工具面（含工具总表） |
| RAG 怎么摄取、怎么检索、怎么降级 | 第 14 章 Knowledge、RAG 与知识图谱 |
| Skill 如何被发现、加载、强制注入与沉淀 | 第 15 章 Skills |
| 多角色、子 Agent、并行与看板如何协作 | 第 10 章 编排与协作 |
| 风险、RoE 与人工门禁如何约束动作 | 第 9 章、第 13 章 |
| 长任务如何恢复、分支与备份 | 第 17 章 持久化、恢复与分支 |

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

每个攻击通道（Stage 1 交接的 URL/finding，或 Host 服务）在 `channel_journal` 中拥有一份持久条目：通道身份（channel_id、类型、目标、finding_id、归属 engagement）；尝试历史（每次工具执行投影为一条 attempt：工具、状态、失败分类、envelope、证据引用、耗时）；结论状态（verdict：confirmed/refuted/deferred/unresolved，以及 next_action）；失败归因（`failure_modes` 聚类与 `dominant_failure_mode`）；相关性分组（`correlation_group`，同 host/WAF/登录边界共享状态）；难度信号（FADE 四维评估）。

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
    Verdict -- 否 --> Journal
    Verdict -- 是 --> Report[证据升级 - 报告]
```

### 6.1 Evidence Judge 与独立复核

Evidence Judge 是测试编排的反馈部件，在执行过程中判断当前观察是否支持假设、是否需要降级、刷新或补充验证。证据判定顺序为 `planned → attempted → observed → candidate → validated → command primitive → L4 → L5`。

accepted 判定在写入事件账本前必须通过确定性独立复核：每条 accepted 判定引用的 EvidenceReference 必须通过 artifact 独立复核（sha256 + 可读性，路径限 `artifacts/` 与 `tmp/`）；判定引用 canary 时，注册表状态必须是 confirmed；可选 baseline/candidate artifact 对必须产生结构化差分（状态码、长度、响应头增删改、正文相似度、标记出现变化），无差异即降级。任何失败自动降级为 `needs_evidence` 并记录明确原因。banner、版本匹配、公开 CVE、Knowledge citation、工具退出码为零和模型自述都不能独立证明漏洞成立。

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

盲注、SSRF、盲 XSS、XXE 外带和命令注入出网这类“看不到响应”的漏洞，需要 Collaborator 式回调端点。控制面内置轻量交互监听器（默认 `127.0.0.1:19090`，公网地址可声明），`interaction_start` 生成随机 token 与回调 URL，目标发起的任何请求按 method/path/query/来源 IP/请求体摘要记录；配置 DNS 域后启用 UDP DNS 回调监听，`interaction_start` 同时返回 `<token>.domain`。监听器有界（token 与记录数量上限、请求体截断、不落盘敏感内容），回调记录必须与 token 精确匹配才算确认。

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

### 8.1 指纹 → CVE 情报闭环

技术栈/版本指纹识别后自动查询 CVE 情报：内置精选表覆盖常见组件（jQuery、Apache HTTPD、OpenSSH、phpMyAdmin、WordPress、PHP、Nginx、Tomcat、Spring Boot、Log4j、OpenSSL、Exim 等），每 engagement 缓存；`cve` MCP（VulnCheck/AttackerKB）与知识库 CVE 文档可挂接为外部源。已知漏洞候选进入通道验证队列并标记高优先级，避免“低垂果实”漏检。

### 8.2 工具注册表与执行治理

`configs/tool-registry.yaml` 声明经过审核的 adapter contract：语义参数、目标类型、阶段、风险、超时、parser、重试与动态策略。工具执行分两条治理路径：确定性 bootstrap 通道（无 LLM 判断的自动通道，声明式命令策略，失败输出 `failure_class` 与 `repair_hint`）；LLM 驱动通道（模型通过原生适配器与通用 shell 执行，由 PolicyEngine、RoE 与一次性 Gate 决定放行）。只读工具同轮以有界线程池并行执行并保持顺序与事件语义；写/门禁工具保持串行。核心编排/skill/交互/攻击链/身份工具在模型可见目录中强制保留，不受工具上限截断。

### 工具总表

下表按能力组列出系统可用的工具契约。状态列：✅ 已就绪（已注册并接入 Tool Runtime）；🔲 待接入（工具已选型，接入后补全细节）。同一能力组内工具按风险分级，实际执行受 Scope、风险模式、RoE 与 Gate 约束。

| 能力组 | 工具 | 状态 |
| --- | --- | --- |
| 目标发现 | `nmap_host_discovery`、`nmap_ping_sweep`、`arp_scan_discovery`、`fping_sweep` | ✅ |
| 端口与服务 | `nmap_scan`、`nmap_service_scan`、`rustscan_fast_ports`、`masscan_fast_ports`、`fscan_intranet_enum` | ✅ |
| Web 枚举 | `curl_http_probe`、`whatweb_fingerprint`、`httpx_probe`、`nikto_web_scan`、`ffuf_content_discovery`、`gobuster_content_discovery`、`feroxbuster_content_discovery`、`katana` | ✅ |
| 漏洞与 CMS 验证 | `nuclei_fingerprint`、`nuclei_safe_templates`、`sqlmap_safe_probe`、`wpscan_fingerprint`、`searchsploit_lookup` | ✅ |
| TLS 与边界分析 | `tlsx_probe`（证书/TLS 指纹）、`cdncheck_probe`（CDN/WAF/云检测） | ✅ |
| 通道验证与浏览器 | `webshell_probe`、`proxy_request`、`browser_verify`、`browser_challenge_solve`、`hydra_configured_credential_check`、`hydra_wordlist_brute` | ✅ |
| 参数与内容发现 | `arjun_parameter_discovery`、`wfuzz_parameter_fuzz`、`cewl_wordlist`（站点词库生成） | ✅ |
| Web 流量 harness（自建） | `http_replay`（Repeater）、`http_intruder`（Intruder，状态码/长度/正则/时间窗/布尔差分） | ✅ |
| 浏览器会话与 SPA（自建） | `browser_session_create`、`browser_session_observe`、`browser_session_mark_solved`、`browser_session_list`、`spa_snapshot_record`、`spa_snapshot_list` | ✅ |
| PoC 契约（自建） | `poc_contract_create`、`poc_contract_verify`、`poc_contract_list` | ✅ |
| OOB 回调验证 | `interaction_start`、`interaction_poll`（HTTP + DNS） | ✅ |
| 情报（自建） | `cve_lookup`（内置精选表 + cve MCP/知识库挂接） | ✅ |
| Windows/内网协议 | `smbclient_enum`、`enum4linux_ng`、`netexec_protocol_enum`、`xfreerdp_connect_check`、`evil_winrm_connect_check`、`smbmap_share_enum`、`impacket_secretsdump`、`impacket_psexec`、`impacket_mssqlclient` | ✅ |
| DNS 枚举 | `dnsrecon_enum` | ✅ |
| 凭据与离线分析 | `credential_candidate_query`、`john_offline_audit`、`hashcat_offline_audit` | ✅ |
| Token 与构造助手 | `jwt_tool_analyze`、`ysoserial_generate`、`phpggc_generate` | ✅（构造类工具人工门禁） |
| Metasploit | `metasploit_module_search`、`metasploit_module_info`、`metasploit_module_options`、`metasploit_check`、`metasploit_module_run`、`metasploit_exploit`、`metasploit_console_rpc`、`metasploit_workspace_state`、`metasploit_session_list`、`metasploit_session_action`、`msfrpcd_status_check` | ✅ |
| Burp 分析调试（可选） | `burp_status`、`burp_active_scan`、`burp_scan_status`、`burp_findings` | ✅（需 Burp Pro） |
| ZAP | `zap_status`、`zap_spider`、`zap_active_scan`、`zap_scan_status`、`zap_findings` | ✅ 已部署（Kali 2.17.0 daemon + 本地 API key） |
| API 契约测试 | `api_contract_import`（OpenAPI/Swagger/Postman）、`api_contract_list` | 🟡 后端已就绪，逐端点安全测试编排待接 |
| Kali 本地执行与文件 | `local_shell_command`、`kali_bash_exec`、`kali_bash_status`、`kali_bash_kill`、`local_file_read`、`local_file_list`、`local_file_write_artifact`、`target_shell_command`、`python_probe_runner` | ✅ |
| 工具发现与注册 | `tool_inventory_query`、`tool_registration_propose`、`tool_registration_enable` | ✅ |
| Knowledge | `knowledge_search`、`knowledge_get_chunk`、`knowledge_get_section`、`knowledge_graph_expand`、`knowledge_verify_citation`、`knowledge_get_document_metadata` | ✅ |
| Skills | `skill_search`、`skill_load`、`skill_unload`、`skill_suggest`、`skill_chain` | ✅ |
| Agent 协作 | `agent_view_graph`、`agent_spawn`、`agent_send_message`、`agent_wait`、`agent_finish`、`agent_stop` | ✅ |
| 跨主机攻击链 | `attack_chain_view`、`attack_chain_advance`、`attack_chain_rollback` | ✅ |
| 测试身份 | `test_identity_read`、`test_identity_register` | ✅ |
| 动作治理（自建） | `action_classify`、`action_register`、`action_mark_executed`、`action_rollback`、`roe_check` | ✅ |
| 词库 | SecLists（目录/参数/子域/弱口令/payload） | ✅ 已部署（用户级 `~/tools/SecLists`） |
| 代理面 | mitmproxy / Caido 作为可选抓包代理源 | 🔲 待接入 |

工具契约数量随工具面持续接入而增长；每个新工具进入 Tool Runtime 前必须经过注册表契约、风险分级、RoE 兼容性与通道归因联动验收。

### 8.3 工具面持续接入

面向真实测试场景，工具面按以下方向持续接入（每个工具进入 Tool Runtime 前完成契约、风险分级、RoE 兼容与通道归因验收）：

| 方向 | 内容 | 验收 |
| --- | --- | --- |
| ZAP 集成 | 守护进程 + API 适配器：被动/主动扫描、spider、上下文与认证、会话复用 | `zap_*` 进入 Tool Runtime 并与通道归因联动 |
| API 契约测试 | OpenAPI/Swagger/Postman 导入 → 端点矩阵 → 每端点安全测试 | 契约导入后自动生成可验证端点清单 |
| 自建测试工具 | 动态 payload 生成引擎、时序盲注提取器、JWT/反序列化构造助手、页面内 JS 工具箱 | 全部进 Tool Runtime 目录 |
| 代理面 | mitmproxy / Caido 作为可选抓包代理源 | 与语义化流量 journal 同源 |
| 词库 | SecLists 目录/参数/子域/弱口令/payload 词库 | Intruder 与目录发现按需读取 |

### 8.4 MCP

MCP 是外部能力边界，接入与治理路线：

| 步骤 | 动作 | 说明 |
| --- | --- | --- |
| 1 | 服务器配置 | stdio 命令或 HTTP 地址，保存密钥白名单 |
| 2 | 只读 probe | 仅 `initialize` 与 `tools/list`，不执行工具 |
| 3 | 目录原子刷新 | 保存完整工具目录与 Schema |
| 4 | 用户审核 | 服务器来源、启动方式、完整能力目录 |
| 5 | 服务器级批准与启用 | 当前及以后发现的工具整体可用 |

每个 MCP 子进程只接收该连接器允许的密钥；MCP 公共情报按 Knowledge 处理，不能自动升级为目标观察证据。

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

图在同一线程上以 Worker 代际为单位推进；服务处理器异常会保留 `handler_mode` 审计信息，路由据此停留在失败节点而不是跳转。

### 10.2 规划器与 Plan-then-Execute

首轮输入先由 Planner 层产出结构化执行计划：从 Scope 确认 → 被动发现 → DNS 归属 → Web 攻击面 → 安全验证 → Stage 1 摘要 → Host 目标选择 → Host 深测 → 报告恢复的完整步骤链，每步声明 worker kinds、Gate、依赖与成功标准。运行中追加或纠正指令通过 `operator-intake:amend` 重新做意图识别与目标提取，输出六类修订；`scope_add` 生成人工确认卡，澄清类信息并入后续规划回合。

### 10.3 动态 Agent 协作与子 Agent

固定的 LangGraph 节点定义“阶段必须做什么”，但模型可以在节点内部通过 `agent_spawn` 拆出继承父级授权范围、风险模式和预算的子 Agent；`agent_send_message` 投递结构化消息并可中断正在执行的模型调用，`agent_wait` 等待时释放租约且不消耗模型轮次，`agent_finish` 把结构化完成报告投递给父 Agent，`agent_stop` 支持级联停止。Agent 图是事件的投影，控制面重启后从事件流重建。系统级专家 Profile 决定“专家如何组装”，模型仍负责“是否拆、拆什么、具体任务”。

子 Agent 并行状态一致性由确定性检查保证：已派生但从未终止的悬空 Agent、消息投递到未注册对象、长期无消息的“饿死”Agent 都会在一致性报告中暴露；报告持久化并可在结果被信任前检查。

### 子 Agent 协作路线

```mermaid
flowchart LR
    Parent[父 Agent] --> View[agent_view_graph 查看现有专家]
    View --> Spawn[agent_spawn 创建子 Agent<br/>继承 Scope - 风险 - 预算]
    Spawn --> Run[子 Agent 独立执行]
    Run --> Wait[agent_wait 挂起等待<br/>释放租约不耗轮次]
    Wait --> Msg[agent_send_message 投递结构化消息<br/>可中断模型调用]
    Msg --> Run
    Run --> Finish[agent_finish 结构化完成报告投递父级]
    Finish --> Check[子 Agent 一致性检查<br/>悬空 - 未知收件人 - 饿死]
    Parent --> Stop[agent_stop 级联停止]
```

### 10.4 并行工具执行

同一模型轮次内相互独立的只读工具调用以有界线程池（默认 3）并行执行，保持调用顺序、事件顺序与失败语义与串行一致；EvidenceStore/SessionStore 写入加锁保证并发安全；写/门禁工具保持串行。

### 10.5 ChannelGraph 深测看板

深测看板把通道状态、攻击链与 Agent 位置投影为统一图：

| 节点/边 | 内容 | 用途 |
| --- | --- | --- |
| 通道节点 | 状态、难度、归因、相关性、证据数 | 一眼看到谁值得继续测 |
| 攻击链节点 | 步骤、当前步、状态 | 跨主机推进与回滚入口 |
| Agent 节点 | 谁在测什么 | 并行工作可见 |
| `evidence_link` 边 | 通道证据与链证据交集 | 证据继承可视化 |
| `working_on` 边 | Agent 与通道关联 | 归属清晰 |

用户可对单个通道下发结构化转向指令（换工具、暂停、升级为 PoC、调整并行），指令按语义执行并写入审计；看板同时展示共享 blocker 汇总、优先级通道与运行统计。

## 11. 学习闭环与遥测

### 11.1 学习闭环

通道失败归因（dominant failure mode）跨通道聚合（默认 ≥2 通道）生成学习推荐：推荐带证据引用（修复历史“零证据草稿被拦”问题）并建议对应 Skill；推荐可忽略、排队或直接“蒸馏”——复用成熟蒸馏管线生成 Skill 草稿，进入既有审核流程后入库。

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

## 12. LLM 与上下文装配

LiteLLM 是统一模型后端依赖。模型配置维度：

| 维度 | 内容 |
| --- | --- |
| Provider | 官方 API、OpenAI-compatible 服务或本地 Ollama 连接信息 |
| Model | Provider 实际支持的模型 ID，不依赖硬编码列表 |
| Routing | 默认模型与角色覆盖（Supervisor/Web/Host/Knowledge/Judge/Distiller/Reviewer） |
| Advanced | 温度、最大输出、上下文、超时、重试与 Provider 特有参数 |
| Secret | API Key 只写入本地 secret store，不回显完整值 |

每个 Agent 节点在调用模型前经过同一条上下文装配链（见下表），长输出不会完整塞入模型上下文：系统保留摘要、关键事实、结构化字段、Evidence 引用和 `artifact_uri`，模型需要细节时通过资源读取工具执行 head、tail、range、grep 或 JSONPath。Context Assembly 刻意保留四种来源（Knowledge、Skills、Tool/MCP Catalog、Observation/Evidence），不合并成一段“增强 Prompt”。

长输出不会完整塞入模型上下文。系统保留摘要、关键事实、结构化字段、Evidence 引用和 `artifact_uri`；模型需要细节时再通过资源读取工具执行 head、tail、range、grep 或 JSONPath。Context Assembly 刻意保留四种来源（Knowledge、Skills、Tool/MCP Catalog、Observation/Evidence），不合并成一段“增强 Prompt”。

### 上下文装配流水线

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
    QR --> M{多通道并行}
    M --> A[OpenSearch BM25]
    M --> B[pgvector HNSW]
    M --> C[PostgreSQL 元数据 - 精确引用]
    M --> D[Neo4j 1-2 hop 有界扩展]
    A --> F[RRF 融合]
    B --> F
    C --> F
    D --> F
    F --> R[TEI bge-reranker 有限候选重排]
    R --> O[输出 citation  -  ranking trace]
    R -. 重排不可用/超时 .-> O
    Q --> G{嵌入熔断}
    G -. 是 .-> A
```

| 检索通道 | 后端 | 作用 | 降级行为 |
| --- | --- | --- | --- |
| 词法 | OpenSearch BM25 | 精确术语与关键词命中 | 查询嵌入熔断时直接走此通道 |
| 语义 | pgvector HNSW | 语义相似召回 | 后端超时进入有界降级窗口 |
| 元数据/引用 | PostgreSQL | 精确文档/版本/chunk/引用查找 | 始终可用 |
| 图谱 | Neo4j | 1–2 跳有界关系扩展 | 图谱不可用时跳过，不阻塞 |
| 重排 | TEI cross-encoder | 有限候选集排序 | 不可用时回退确定性 RRF 顺序 |

检索全程受控：单次会话设置总检索轮次、token 预算、超时与熔断；每个结果必须带 source version、chunk hash、citation 与 ranking trace。知识库检索可按任务整体关闭（任务级 `enable_knowledge` → intake 意图 → 运行时默认值），关闭后跳过查询改写、嵌入与重排，Skills、MCP 与原生工具不受影响。

摄取与更新遵循“对象版本 + 内容 hash → 解析与清洗 → 文档感知切分 → PostgreSQL 权威事务 → pgvector/OpenSearch 投影 → 图谱候选提取 → 人工确认 → Neo4j 投影”。图谱候选按 chunk 隔离失败并保留部分覆盖，缺少原文引用的候选被拒绝；候选经人工确认后触发后台重建。检索组合 BM25、pgvector、元数据与图谱通道，RRF 融合后由 TEI 对有限候选重排；查询嵌入带缓存并按 provider 熔断降级；单次会话设置总检索轮次、token 预算、超时和熔断。知识库检索可按任务整体关闭以提速。

Knowledge、联网资料和 MCP 公共情报统一标记为 `source=knowledge`、`evidence_eligible=false`；只有绑定批准目标且来自实际工具执行的现场结果才可标记为 `source=observation`。控制面把资产、服务、候选发现和攻击路径同步到 Neo4j，使知识图谱与攻击面图连通成跨域图。

## 15. Skills

Skill 保存“如何做”，Knowledge 保存“已知什么”。系统维护两类 Skill：技能插件（用户创建、外部下载或精选包，Agent 先读元数据再懒加载正文）与测试经验（成功任务自动沉淀，审核发布后显式加载）。精选实战 Skill 包括 `waf-challenge-bypass`、`captcha-challenge-handling`、`credential-leak-search`、`spa-js-surface-mapping`、`exposed-source-and-config-discovery`、`file-upload-validation`、`web-request-crafting` 等。

### 按需加载技术路线

```mermaid
flowchart LR
    Discover[目录 - 索引发现<br/>skills -  目录  -  .netsec-skill-index.json] --> Meta[轻量元数据<br/>name  -  description  -  tags  -  CWE]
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

系统会根据已批准资产的 `waf_blocked` 覆盖、WAF 指纹和候选发现族，自动把对应攻击 Skill 作为强制内容注入执行上下文，而不是等待模型自行调用 `skill_load`。Experience Skill 不默认进入 Agent 自动搜索目录；旧任务 Evidence 不会随 Skill 迁移到新任务。

## 16. MCP

MCP 用于接入系统外部的工具服务，不替代原生 Tool Runtime。接入与治理路线见第 8.4 节；默认 Kali 配置准备以下连接器：

| 连接器 | 用途 | 数据性质 |
| --- | --- | --- |
| GitHub Security | 代码/仓库安全情报 | Knowledge |
| CVE | 漏洞情报（VulnCheck/AttackerKB） | Knowledge，配合指纹形成候选 |
| OSINT | 公开信息检索 | Knowledge |

每个 MCP 子进程只接收该连接器允许的密钥；MCP 公共情报按 Knowledge 处理，不能自动升级为目标观察证据。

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

需要备份的权威数据包括 PostgreSQL 数据、Knowledge 原始对象、运行 Evidence 与最终 artifact、已发布 Experience Skills、`runtime/config` 与 `runtime/secrets`。OpenSearch 和 Neo4j 是可重建投影，但生产使用仍应配置快照和恢复流程。

## 18. Web 产品结构

| 页面 | 用户任务 |
| --- | --- |
| Agent Cockpit | 新建会话、发送任务、查看消息/工具/Observation/Gate/通道状态和当前状态 |
| 任务中心 | 管理全部 Mission，执行暂停、继续、Fork 和切换 |
| 资产 | 审核候选、查看来源关系、Web Surface、通道状态与批量操作、创建 Handoff |
| Host | 查看 L1-L5、Evidence Judge、Reflection、Checkpoint 与阶段质量门 |
| 深测看板 | ChannelGraph、Web 流量工具、Canary 生命周期、结构化转向、运行统计 |
| 报告 | 阅读、审核和管理报告版本 |
| Knowledge | 上传/抓取、版本、检索、reindex 和图谱候选审核 |
| Skills | 管理技能插件、测试经验与学习推荐 |
| 设置 | 模型、角色路由、风险、RoE、数据库、Embedding、搜索、图谱、MCP、工具和运行统计 |

前端遵循整体性能与状态同步原则：大列表虚拟化与懒加载、事件驱动的状态同步（任务中心/会话/资产页一致）、长操作后台执行并展示进度、批量操作对选中集统一生效、工具状态与 Kali 实际安装一致。Agent Cockpit 的中间时间线只展示与当前 Conversation 相关的用户消息、Agent 计划、Tool call、Observation、Evidence Judge、Reflection 和 Gate；右侧状态栏只表达当前 Mission 的阶段、Agent、正在运行的工具、待确认项、Evidence 数量、通道状态摘要、Knowledge/Skill 状态和下一步。Web 采用 key-based i18n。

## 19. 配置与秘密管理

| 路径 | 职责 |
| --- | --- |
| `configs/runtime.defaults.yaml` | 只读产品默认值和 Kali bootstrap 基线 |
| `configs/tool-registry.yaml` | 只读原生工具契约 |
| `runtime/config/` | Web 保存的系统、模型和 MCP 当前配置 |
| `runtime/secrets/` | 数据库、模型、MCP 和集成密钥 |
| `runtime/state/` | SQLite fallback、通道状态、Canary、流量、浏览器会话、PoC、治理、CVE、阶段门、RoE、遥测、学习推荐等运行时状态 |

Web 不改写仓库内默认配置。数据库、Embedding、搜索、图谱和对象存储属于重启生效配置；保存后由 UI 明确提示受控重启和必要的 reindex。正常部署不要求用户在每次启动前手工 export 大量环境变量。

## 20. 安全边界

- 目标必须来自用户明确输入或经用户批准的候选资产；真实目标必须绑定 RoE。
- Scope 与 RoE 约束在工具执行前再次校验，不能只依赖 Prompt。
- 密钥不写入 Git、不进入模型上下文、不透传给无关 MCP。
- 原始工具输出和 Evidence 按目标、Mission、Host Run 隔离。
- Human Gate 是一次性、可审计且可恢复的决定。
- Knowledge 与 observation 严格区分；模型自述不作为证据。
- Skill 不携带客户目标、凭据、原始 Evidence 或会话转录。
- 写/利用动作有破坏性指数、补偿动作与回滚审计；越界动作在平台层拒绝。
- Web/API 默认只监听回环地址，首次 Kali 部署通过 SSH tunnel 访问。

## 21. 工程验证策略

工程验证与产品中的证据原则保持一致：测试不能只证明接口返回成功，还要证明状态推进、工具执行、人工中断、引用和恢复语义一致。验证分四层：

| 层 | 内容 | 承担的证据职责 |
| --- | --- | --- |
| 静态验证 | Python compileall、TypeScript typecheck、i18n key 检查、production build | 语法与构建 |
| 单元/契约验证 | Scope、Policy、工具 parser、Graph、Knowledge、Skills、MCP、报告、通道状态、Canary、流量、治理与恢复 | 结构语义 |
| 录制回放 | recorded provider + fake tools 验证真实 tool-loop | 不冒充模型的执行语义 |
| Kali 实机 | 真实 LiteLLM、数据栈、Ollama、MCP、原生工具、ZAP/浏览器与授权目标端到端验证 | 外部依赖与真实行为 |

除测试层外，产品内提供独立的演示/回放通道：以 `demo_mode=true` 创建的 Engagement 是演示项目（默认 `example.test`），嵌入式 Worker 对该项目强制使用录制模型回复并禁用真实工具执行，因此不产生任何真实流量、不依赖模型密钥与外部工具；时间线、任务与证据展示和真实项目一致，演示证据不进入正式报告。

Windows 验证可以证明工程结构和理论流程收口，但不能替代 Kali 工具版本、外部服务、真实模型和真实授权目标验证。完整步骤见 [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)。
