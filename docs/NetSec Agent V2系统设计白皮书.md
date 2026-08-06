# NetSec Agent V2 系统设计白皮书

## 1. 设计目标

NetSec Agent V2 是面向授权安全测试的长任务 Agent 平台。系统的核心目标不是把一组扫描命令包装成聊天界面，而是建立一条可规划、可执行、可审核、可恢复、可追溯的测试链路：

- 用户通过 Web 描述目标和测试意图，不需要先组织 CLI 参数。
- 大模型负责理解目标、提出计划、选择工具、分析观察结果和修正路径。
- LangGraph 负责持久状态、条件路由、人工中断、Checkpoint、Resume 和 Fork。
- 原生工具运行时和 MCP Connector 负责把实际能力以结构化 Tool 暴露给模型。
- Scope、Policy、Human Gate 和 Evidence Judge 保留确定性约束，不交给模型自由解释。
- Knowledge、Skills、工具观察和报告共享统一引用体系，避免上下文中出现无法追溯的结论。
- Web UI 是正式产品入口；CLI 只承担安装、维护、诊断和离线回放。

系统的增量不依赖某一个扫描器或某一种模型，而在于把原本分散的测试环节组织成可持续推进的决策系统：

| 设计问题 | 选择 | 直接作用 |
| --- | --- | --- |
| 安全测试路径会随观察结果变化 | 使用状态图和条件边，而不是固定命令序列 | 允许修复、回退、分支和跨阶段路由 |
| 模型擅长决策但不适合作为安全边界 | LLM 负责计划，确定性服务负责 Scope、Policy 和 Evidence | 保留 Agent 自主性，同时让关键约束可验证 |
| 工具输出庞大且生命周期不同 | 使用 ToolResultEnvelope、artifact 和 freshness | 防止旧结果、长输出和无来源结论污染上下文 |
| 背景事实、操作方法和执行能力性质不同 | 分离 Knowledge、Skills、原生 Tool 与 MCP | 让上下文可按需组合，而不是一次性全部注入 |
| 长任务会中断并产生替代路径 | 持久化 Mission、Conversation、Checkpoint 和 Fork | 支持恢复和对比不同验证策略 |
| 漏洞结论需要逐级证明 | 使用 proof-loop 和 Evidence Judge | 把工具命中、候选、验证和影响证明分开 |

设计重点不是让模型执行更多动作，而是让每个动作都能说明依据、目标、预期证据和失败后的处理方式。

## 2. 总体架构

```text
Browser
  -> React Web Console
     -> FastAPI Control Plane
        -> Engagement / Mission / Conversation / Gate / Report API
        -> NetSec GraphExecutionRuntime
           -> LangGraph global graph
           -> Host L1-L5 subgraph
           -> embedded AgentWorkerDaemon
              -> LiteLLM / LangChain model adapter
              -> Context Assembly
              -> native Tool Runtime
              -> tools from approved MCP servers
              -> Evidence Judge / Reflection
        -> PostgreSQL or SQLite
        -> Knowledge Service
           -> object source
           -> PostgreSQL + pgvector
           -> OpenSearch BM25
           -> Neo4j projection
           -> TEI cross-encoder reranker
        -> Skill Service
           -> plugin catalog
           -> experience skill lifecycle
```

工程实现采用成熟框架承载通用能力：

| 层 | 主要技术 | 职责 |
| --- | --- | --- |
| Web | React 19、Ant Design 6、Ant Design X、TanStack Query、React Router、React Markdown | 产品界面、数据查询、变更操作、Markdown 和图谱展示 |
| API | FastAPI、Pydantic | 控制面接口、契约校验、配置、事件和 Web 静态资源 |
| Agent | LangGraph、LangChain、LiteLLM | 图执行、Checkpoint、模型路由、Tool calling 和上下文装配 |
| 持久化 | SQLAlchemy、PostgreSQL/SQLite | 产品对象、运行状态、事件和引用的权威存储 |
| Knowledge | pgvector、OpenSearch、Neo4j、Hugging Face TEI、MarkItDown、pdfplumber、pypdf、Tree-sitter | 文档解析、混合检索、重排、图谱和引用 |
| 运行环境 | Kali、Docker Compose、Ollama | 安全工具、数据服务和本地 Embedding |

框架不拥有 NetSec 的安全语义。Scope、工具风险、证据等级、报告状态和 Skill 发布规则属于第一方产品契约，升级框架时不能改变这些边界。

## 3. 产品对象模型

系统把用户操作对象和内部执行对象分开，避免把 worker task、graph node 和用户任务混在同一个列表中。

| 对象 | 作用 | 用户是否直接管理 |
| --- | --- | --- |
| Engagement | 一次授权项目，保存 Scope、配额、资产、任务和产出 | 是 |
| Mission | 用户可识别的 Stage 1 或 Host 任务 | 是 |
| Conversation | 一个 Mission 的交互分支，可存在主会话和 Fork | 是 |
| ScopePolicySnapshot | 经用户确认的不可变目标边界 | 审核时查看 |
| Graph Run | LangGraph 的持久执行实例 | 高级详情 |
| Runtime Task | Agent Worker 领取的节点工作项 | 高级详情 |
| Asset / Service | Stage 1 发现并经过来源追踪的候选对象 | 是 |
| PentestHandoff | 从批准资产创建 Host Mission 的版本化交接包 | 是 |
| Host Run | 单个 Host Mission 的隔离 proof-loop | 是 |
| Action Request | Scope、Host 启动、高风险操作、恢复或发布 Gate | 是 |
| Evidence Reference | 指向目标观察、工具产物和判定依据的引用 | 是 |
| Report Revision | 实时摘要、草稿、审核中、最终或被替代版本 | 是 |
| Skill Package | 技能插件或已发布测试经验 | 是 |

一个 Engagement 可以包含多个 Mission。一个 Mission 可以包含主 Conversation 和多个 Fork Conversation。每个 Host Handoff 创建独立 Host Mission 和 Host Run，不能把多个目标混入同一个证据命名空间。

## 4. 两阶段测试模型

两阶段划分来自安全测试中两个性质不同的问题。资产阶段首先回答“哪些对象属于授权范围、它们之间是什么关系、哪些入口值得继续”；Host 阶段再回答“某个明确目标上的假设能否被现场证据证明”。如果把两者放在一个连续扫描循环中，候选域名、共享基础设施和第三方服务容易被误当成可主动验证目标，多个 Host 的证据也容易混在一起。

Stage 1 与 Stage 2 因此不是简单的前后页面，而是两个证据和风险边界。二者通过版本化 PentestHandoff 交换已批准目标、服务观察、候选假设、Knowledge citation、Skill refs 和 Evidence refs。

### 4.1 Stage 1：资产攻击面识别

Stage 1 接受域名、URL、CIDR、ASN、IP 或 Web/API 入口。它负责：

1. 解析用户意图并规范化目标。
2. 建立 Scope 候选和配额约束。
3. 执行被动发现、DNS、证书、ASN 和公开信息收集。
4. 判断 CDN、WAF、共享基础设施、第三方 SaaS 和归属边界。
5. 对用户批准的资产执行完整 Web/API 攻击面评估。
6. 形成候选发现（含可交接的攻击通道）、资产关系、来源和置信度。
7. 为用户选择 Host 目标准备 Handoff。

发现结果默认是 candidate，不会因为被发现就自动进入主动扫描范围。默认部署会在 intake 确认 Scope 后自动批准范围内候选（子域、URL、解析 IP 和服务）并拒绝范围外候选；`auto_approve_candidates=false` 时改为逐个人工审批。主动动作必须绑定已确认的 `ScopePolicySnapshot`。

#### Stage 1 的 Agent 组合

Stage 1 由一组明确职责的 Agent Worker 串联，每个 Worker 输出结构化契约并由 Evidence Judge 校准：

| Worker | 职责 | 关键输出 |
| --- | --- | --- |
| `passive_recon` | 子域与资产被动发现（subfinder/amass） | `asset_discoveries`（候选资产） |
| `dns_ownership` | DNS/证书/ASN 归属与边界分析 | `asset_discoveries` + `ownership_conclusions` |
| `asset_review` | 按 Scope 确认候选资产进入 Web 评估范围（默认自动批准，可关闭） | 已批准资产 |
| `web_surface` | 对已批准资产执行 Web/API 攻击面评估 | `web_assessment` + `coverage` + `candidate_findings`（攻击通道） |
| `technology_waf` | WAF/CDN/技术栈识别 | 边界信号 |
| `safe_validation` | 用低影响方式（nuclei safe templates 等）验证候选条件 | 候选发现升级或反证 |
| `evidence_judge` | 区分观测、候选与已证明证据 | 证据校准 |
| `stage1_summary` | 覆盖、缺口与交接总结 | Handoff 输入 |

#### Worker 代际门禁

Stage 1 按代（generation）推进，而不是一次图运行跑完所有节点。LangGraph 在一个节点把该代 Runtime Task 物化后即停在 `wait_for_workers`，直到这一代的全部 worker 进入终态；服务节点失败时状态机停留在原节点等待重试，不会把失败处理结果当作完成而继续前进。默认顺序为：

```text
web_asset_discovery（passive_recon + dns_ownership）
  -> 代际等待
  -> web_surface_assessment（web_surface + technology_waf + knowledge_retriever + skill_loader，
     评估记录出现后追加 safe_validation）
  -> 代际等待
  -> stage1_summary（attack_correlator 异步增强，不阻塞摘要与交接）
  -> target_selection（Host 目标选择门禁）
```

这个顺序保证新任务不会因为“根域已被自动批准”就直接跳到摘要或 Host 选择；`stage1.summary` 只有在覆盖与安全验证代完成后才产生，`attack_correlator` 的攻击路径增强不成为交接门禁。

#### Web 攻击面测试清单

`web_surface` 的输出契约要求模型系统性地覆盖以下清单，并在 `coverage` 中逐项记录状态（observed / not_found / not_applicable / blocked），避免“探测了但没有覆盖结论”：

1. 服务识别：端口到 HTTP/TLS 服务、证书、重定向、虚拟主机。
2. 技术指纹：服务器、框架、语言、前端框架，以及 WAF/CDN 边界。
3. 内容发现：robots.txt、sitemap、常见路径、备份/源码文件（.git/.env/.bak）、管理入口、登录入口、API 端点与 API 规范（/swagger、/openapi）。
4. 认证与上传面：登录/管理界面、上传端点及其行为。
5. 安全配置：安全头（HSTS/CSP/X-Frame-Options/X-Content-Type-Options）、CORS、TLS 观测。
6. 错误行为：堆栈、框架默认页、详细错误信息等泄露信号。
7. 注入通道假设：SQLi、XSS（反射/存储/DOM）、命令注入、SSTI、路径遍历、XXE、SSRF、开放重定向、文件上传——每个候选记录 `channel_type / url / param / method`，全部为观测级假设。
8. 已知 CVE 候选（组件版本映射）与子域接管候选（悬空 CNAME）。

攻击通道的类别不限于 SQLi 与 XSS。完整类别包括 `sqli | xss | command_injection | ssti | path_traversal | xxe | ssrf | open_redirect | file_upload | auth | access_control | security_misconfiguration | known_cve | subdomain_takeover | content_discovery | info_disclosure`。

#### 测绘分析层：关联、验证计划与攻击路径

资产测绘不是“把域名列出来”就结束。Stage 1 在探测落库后会继续产出四层分析产物，全部持久化并进入交接：

1. **资产覆盖状态**：每个已批准资产标记 `uncovered / probing / live / waf_blocked / no_response / assessed`，支撑“到底覆盖了多少”的可解释进度，而不是只看有没有评估记录。
2. **关联簇（ASM correlation）**：按解析 IP、技术栈、WAF 前置、暴露面（login/api/admin/upload）聚合资产，给出“同 IP 建议代表主机深测”“同技术栈可复用 CVE 验证”“WAF 前置先找绕过通道或源站入口”这类可执行判断。
3. **逐通道验证计划**：每个候选发现映射到明确的 Stage 2 验证序列（工具 + 门禁 + 命令模板）。通道不限于 SQLi/XSS：命令注入、SSTI、路径穿越、XXE、SSRF、开放重定向、文件上传、已知 CVE、子域接管、内容发现、认证/爆破、webshell/命令通道、代理转发、浏览器侧行为都有对应适配器（见 7.2 工具矩阵）。
4. **攻击路径（attack_correlator）**：LLM 关联分析 worker 把资产、服务、技术栈、WAF/CDN、发现和关联簇综合成结构化攻击链假设——每条路径包含链路、依据、优先级、置信度和精确验证序列，随 `PentestHandoff` 进入 Stage 2。

这些分析产物与资产图同步到 Neo4j（见 9.5），使“资产 → 服务 → 发现 → 路径 → 知识实体”成为可查询的跨域图。

#### 观测与验证的边界

Stage 1 在 safe_mode 下是观测级：不投递载荷、不执行 sqlmap/nuclei 验证、不尝试认证绕过。`candidate_findings` 是带证据引用的假设，不因“被发现”而升级为已验证漏洞。这些攻击通道通过 `PentestHandoff` 交接给 Stage 2，由 `sqlmap_safe_probe`、`nuclei_safe_templates` 或 Burp 在对应风险模式下验证。

### 4.2 Stage 2：Host proof-loop（双入口、分支汇合）

Stage 2 不再只有“从 IP 扫端口”一条路线。批准目标进入 Host 阶段时按入口分两支，最终在服务器侧汇合：

- **直接 Host 入口**：显式 IP / IP:port / 服务资产，不需要 Stage 1 Web 覆盖，从 `l1_service_recheck` 进入端口/服务主线。
- **Web 入口**：URL 即 host+port 的 Web/API 资产，先走 Web 攻击通道主线（L1'→L2'→L3'），验证出可利用通道后再汇入服务器侧主线（PoC → L4 → L5 → 内网/横向）。

```text
host_context_bootstrap
  ├─ (有 attack_channels / Web 资产) -> web_attack_channel_review
  │     -> web_existence_validation      (L2' 存在性：nuclei-safe / ffuf / 请求对)
  │     -> web_access_validation         (L3' 越权/敏感数据/注入/认证验证)
  │     -> poc_strategy_selection        (汇合：进入服务器侧升级)
  │     └─ 无存在性/无候选 -> host_evidence_judge
  └─ (直接 IP/服务) -> l1_service_recheck -> l2_hypothesis_generation -> l3_safe_validation
        -> poc_strategy_selection
  -> host_high_risk_gate -> command_primitive_verification
  -> l4_control_validation -> l5_impact_validation
  -> host_evidence_judge -> host_repair_reflection -> host_checkpoint_resume -> host_report_recovery
```

| 层级 | 设计含义 | 阶段产出（每步都有成果/价值/风险评定） |
| --- | --- | --- |
| L1' `web_attack_channel_review` | 把 Stage 1 交接的每个攻击通道物化为验证工作单 | 工作单清单：通道 URL/参数/方法 → 验证工具与模式；无通道则直接回退服务主线 |
| L2' `web_existence_validation` | 验证通道“存在”：URL/参数可达、响应有差异、nuclei-safe/ffuf 命中入口 | 存在性证据：请求对响应差、端点/参数列表、nuclei 模板命中；价值=可验证通道数，无差异即反证 |
| L3' `web_access_validation` | 验证越权/敏感数据/注入/认证逻辑：未认证 vs 认证请求对、IDOR 对象替换、浏览器行为证明 | 候选漏洞与证据：状态码/内容差异、越权数据、注入回显；价值=可确认漏洞，证据不足降级 |
| L1 | 复核目标可达性、端口、协议和真实服务 | 服务观察：开放端口、协议、版本指纹 |
| L2 | 基于服务观察、Knowledge 和 Skill 建立可证伪的漏洞假设 | 假设清单 + TTP/工作单 |
| L3 | 使用低影响方式验证漏洞条件 | 候选/已证条件，保留失败与反证 |
| PoC Strategy | 在成熟工具、Metasploit、脚本和自定义探针之间选择策略 | 选定策略与预期证据 |
| Command Primitive | 证明目标侧命令、会话、回读或回调能力 | 命令/回调证据 |
| L4 | 证明稳定控制和目标侧反馈，不以一次输出替代控制证据 | 控制证据 |
| L5 | 在授权范围内验证有界影响，并记录前后状态 | 影响证据与前后状态 |

Web 入口的验证工作单不再要求先做端口扫描：`web_attack_channel_review` 直接消费 handoff 的 `attack_channels`，每个通道绑定验证工具（sqli→sqlmap_safe_probe、known_cve→nuclei_safe_templates、auth→浏览器/请求对、idor→请求对、xss→browser_verify）。所有验证产出进入统一的 Evidence Judge 做证据等级与价值评定；证据不足时 Reflection 生成有界 repair action，不可修复时进入阻塞、报告或恢复路径，不允许无限重试。

#### 跨目标攻击链

当一条攻击路径涉及多个已批准目标时，Stage 2 不再只是“每个目标一个独立 Mission”。系统把这些目标组成一条有序链：

- **顺序门禁**：第 N 步不会在第 N-1 步终结前启动；
- **证据继承**：后一步启动时自动合并前序步骤的证据引用；
- **产物传递**：前序步骤可发布结构化链产物（凭据引用、会话、代理端点、webshell URL、token），`value_ref` 只存引用不存明文，随 handoff 进入后序步骤上下文；
- **自动推进**：前一步成功完成后，编排器自动启动下一个已就绪步骤；也提供手动 `attack-chains/:advance` 与 `:publish-artifact` 接口。

这使“同 IP 集群内跳转、共享凭据复用、经代理/webshell 的横向验证”成为受控的执行编排，而不是仅靠模型在单目标上下文里自行发挥。

#### 交接通道的强制覆盖与模式体检

Stage 1 的攻击通道（candidate_findings 中的 channel_type/url/param/method）随 `PentestHandoff` 进入 Host 节点上下文（`attack_channels`）。`web_attack_channel_review` 的输出契约要求：**每个交接通道必须有一个对应的验证工作单**（指定工具与所需模式，如 `sqlmap_safe_probe` 验证 SQLi、`nuclei_safe_templates` 验证已知 CVE、`burp_active_scan` 交互分析、`curl_http_probe` 反射检查）。缺少任一通道的工作单即视为契约失败，节点自动重试并在纠正信息中列出缺失通道——避免模型只做端口扫描而漏掉 Stage 1 发现的 Web 漏洞；直接 IP/服务入口仍由 `l2_hypothesis_generation` 承担同样的强制覆盖。

由于 sqlmap/nuclei/Burp 主动验证被 safe_mode 门禁挡住（safe_mode 只允许观测级检查），Host Start 门禁会在“存在未验证交接通道且运行模式为 safe_mode”时显示风险模式警告，提示用户先切换为 manual_review/open_mode 再批准，或批准后在 manual_review 运行中完成验证。这样“先摸面、再切模式、后验证”成为显式流程而不是隐式假设。

明确 IP、IP:port 或服务可以经过 Scope 确认后直接进入 Host 路径，不强制执行完整域名发现。

## 5. LangGraph 执行主干

安全测试编排不能只表达“节点 A 完成后运行节点 B”。它还需要表达等待用户、证据不足、工具失败、旧观察失效、直接进入 Host、返回修复、从 Checkpoint 分叉等条件。LangGraph 在这里承担的是持久状态机，而不是替代 Agent 决策。

全局图包含十一个产品节点：

| 节点 | 角色 | 主要输出 |
| --- | --- | --- |
| `operator_intake` | Supervisor | 规范化意图、初始计划、下一步 |
| `scope_confirmation` | Human Gate | Scope、风险模式、配额和批准资产 |
| `web_asset_discovery` | Web Asset Intelligence | 候选资产、来源、Knowledge/Evidence 引用 |
| `asset_review` | Human Gate / 自动批准 | 已批准资产集合（默认按 Scope 自动批准，可关闭） |
| `web_surface_assessment` | Web Asset Intelligence | Web/API 攻击面、候选发现和阻塞项 |
| `stage1_summary` | Web Asset Intelligence | 覆盖摘要、缺口、攻击路径与 Handoff 输入 |
| `target_selection` | Human Gate | Stage 2 目标和 Handoff |
| `host_pentest` | Host Pentest | Host 子图、观察和证据 |
| `evidence_judge` | Evidence Judge | 等级校准、降级、修复或接受 |
| `skill_distiller` | Skill Distiller | 测试经验草稿 |
| `report_recovery` | Supervisor/Report | 报告生命周期、恢复信息和终态 |

`NetSecGraphExecutionRuntime` 统一管理 compiled graph、Graph Run、thread/branch、Checkpoint、Resume、Fork 和 Mission/Conversation 映射。单机产品默认使用内嵌 `AgentWorkerDaemon` 领取 Runtime Task；外部 worker 仅用于进程隔离或长期守护，不能与内嵌 worker 同时竞争同一队列。

维护 worker 只负责索引、刷新和投影等后台任务，不替代 Agent 的 LLM tool-loop，也不伪造 Stage 1 或 Host 结果。

图节点定义阶段职责和状态契约，模型决定节点内部的计划、工具选择和修复方向。这样既避免把测试路径写成僵硬 playbook，也避免让一段自由对话承担任务状态机的职责。

全局图在同一线程上以 Worker 代际为单位推进：`web_asset_discovery` 与 `web_surface_assessment` 各自物化 Runtime Task 后进入 `wait_for_workers`，同一代全部 worker 终态后由后续图运行继续。服务处理器异常会保留 `handler_mode` 审计信息，路由据此停留在失败节点而不是跳转；`stage1_summary` 只在覆盖与安全验证完成后产生摘要，攻击路径增强任务不阻塞交接。控制面重启后从 checkpoint 恢复图位置，已完成的代不会重复物化。

全局图在 `production_plan` 模式下已把全部 11 个节点接到真实服务处理器（`build_service_node_handlers` + 控制面服务 caller）：`operator_intake` 生成规划产物、`scope_confirmation` 等待确认、`web_asset_discovery`/`web_surface_assessment` 物化对应 Runtime Task、`stage1_summary`/`target_selection` 产出交接输入、`report_recovery` 收敛报告。LangGraph 承担路由、状态、Checkpoint 与 Human Interrupt，服务处理器承担实际状态变更。

### 5.1 动态 Agent 协作层

固定的 LangGraph 节点定义“阶段必须做什么”，但它不限制模型在节点内部如何组织工作。成熟长任务 Agent 需要能够把一个大目标拆成并行或串行的专家子任务、在子任务之间传递结果、并在等待时把执行权交还给调度器。V2 在 Runtime Task 之上增加了一层事件驱动的 Agent 协作图，与 LangGraph 状态机并行工作：

- **Agent 图是事件的投影**。注册、状态、消息、完成和停止全部写入 `agent_graph.*` 事件；控制面重启后从事件流重建整棵 Agent 树，不依赖易失内存。每个动态 Agent 对应一个带 `parent_task_id` 的 Runtime Task，因此 Worker Pool 可以像认领普通节点一样认领子任务。
- **子任务继承父级授权**。`agent_spawn` 创建子 Agent 时复制父任务的 ScopePolicySnapshot、风险模式、预算和证据命名空间。子 Agent 只能在其继承边界内调用工具；超出范围的调用仍由 PolicyEngine 直接阻止，而不是依赖提示词自律。这是 V2 相比“自由子 Agent + 沙箱兜底”的通用框架更强的一点。
- **系统级专家 Profile**。`configs/subagent-profiles.yaml` 预置了 `subdomain_recon`、`web_surface_prober`、`sql_injection_validator`、`xss_validator`、`evidence_reviewer`、`knowledge_deep_dive` 等 Profile，每个 Profile 声明角色、worker 契约、建议技能、工具提示和轮次预算；`agent_spawn(profile=...)` 让模型引用系统实体而不是自由发挥，Profile 负责“专家怎么组装”，模型仍负责“是否拆、拆什么、具体任务”。
- **Agent 间通信有结构化语义**。`agent_send_message` 向目标收件箱投递 query/instruction/information 消息；`agent_wait` 把当前 Agent 挂起（状态 `waiting_agent`、释放租约、不消耗模型轮次），消息到达后任务自动恢复为可认领；`agent_finish` 将完成报告（摘要、发现、建议）作为结构化消息投递给父 Agent；`agent_stop` 支持叶子优先的级联停止。
- **模型可全局查看协作图**。`agent_view_graph` 返回缩进树和状态计数，模型在创建子 Agent 前先检查是否已有同类专家，避免重复劳动；Web Cockpit 右侧的“Agent 协作图”面板用同一份投影展示父子关系、状态和待处理消息数。
- **并行执行与消息中断**。内嵌 Worker Daemon 默认每个 Engagement 并行领取 4 个任务（`--agent-worker-max-parallel`，环境变量 `NETSEC_V2_AGENT_WORKER_MAX_PARALLEL`，上限 16），每个并行 Worker 使用独立 HTTP client 与租约，LangGraph 权威图推进仍由 daemon 级锁串行化。是否 spawn 子 Agent 完全由模型自主决定（通过 `agent_spawn` 工具调用触发），提示词只提供决策框架，不强制拆解。消息投递给正在执行模型调用的 Agent 时，控制面会设置进程内中断信号，Worker 的流式轮询在安全边界中止当前轮次并把任务保持为可认领，下一轮直接处理收件箱——优先级/紧急消息因此是真实的中断语义，而不是只写一条待读记录。

协作层不替代安全边界：动态子 Agent 仍然是 Runtime Task，仍然经过 Context Assembly、Tool Runtime、PolicyEngine、Evidence 和 Human Gate 的同一套执行路径。

### 5.2 规划器（Planner）与 Plan-then-Execute

首轮输入不是直接创建任务，而是先由 Planner 层（Supervisor 的规划子角色，LangGraph 的 `operator_intake` 节点）产出结构化执行计划。规划产物除起点阶段、意图、目标、确认卡外，还包含 `execution_steps`：从 Scope 确认 → 被动发现 → DNS 归属 → Web 攻击面 → 安全验证 → Stage 1 摘要 → Host 目标选择 → Host 深测 → 报告恢复的完整步骤链，每步声明 worker kinds、Gate、依赖与成功标准；直接 Host 入口会裁剪为 Host 子链。

任务运行中用户追加信息或纠正指令时，`operator-intake:amend` 对增量消息重新做意图识别与目标提取，输出六类修订：`scope_add`（新目标）、`phase_advance`（阶段推进建议）、`focus_shift`、`parameter_adjust`、`clarification_only`（信息追问）、`out_of_scope_proposal`。`scope_add` 会把新目标作为候选资产落库并生成 `scope_amendment` 类型的 ActionRequest（Human Gate）：批准后新根域名加入授权范围（`scope.amended` 事件）且候选资产获批，拒绝则候选资产被拒，范围保持不变。纯澄清信息写入 `operator_intake.amended` 事件供下一个规划回合消费，实现“对话中途改计划”而不破坏状态机。

Cockpit 的任务进度卡片会展示 `execution_steps` 步骤链（Scope 确认 → 发现 → DNS → Web 攻击面 → 验证 → 摘要 → Host 交接 → 深测 → 报告），并按当前阶段标注 done/current/pending，让用户看到任务“正走到哪一步”。

### 5.3 跨主机攻击链执行

`attack_correlator` 只产生跨主机路径假设；真正执行需要专门的顺序编排。攻击链投影（`attack_chain.*` 事件）把每条跨主机路径物化为有序步骤链：每步绑定 asset/service/channel/impact 与目标资产，只有当前步骤可以被推进（`attack_chain_advance`），前一步的证据自动继承到链级 Evidence，失败/阻塞步骤暂停整条链。Agent 通过 `attack_chain_view` / `attack_chain_advance` 两个工具查看与推进链；控制面在 `agent_runtime.attack_paths_committed` 后自动物化跨主机链。这样 pivot/横向验证从“单 Host 上下文里的一句假设”变成有顺序门禁、有证据继承、可审计的跨机执行模型。

## 6. LLM 与上下文装配

### 6.1 模型路由

LiteLLM 是统一模型后端依赖，不是可选插件。Web 配置默认模型、Provider 凭据和角色模型路由；Supervisor、Web Asset、Host、Knowledge、Evidence Judge、Skill Distiller 和 Skill Reviewer 可以继承默认模型，也可以覆盖模型和高级参数。

模型配置分为：

- Provider：官方 API、OpenAI-compatible 服务或本地 Ollama 等连接信息。
- Model：Provider 实际支持的模型 ID，不依赖硬编码列表保证完整性。
- Routing：默认模型和角色覆盖。
- Advanced：温度、最大输出、上下文、超时、重试和 Provider 特有参数。
- Secret：API Key 只写入本地 secret store，不回显完整值。

### 6.2 Context Assembly

每个 Agent 节点在调用模型前经过同一条上下文装配链：

1. 当前 Engagement、Mission、Conversation、Scope 和 Graph 状态。
2. 当前阶段目标、证据要求、剩余配额和待处理 Gate。
3. 最近消息和压缩后的会话摘要。
4. 当前角色和阶段可见的工具目录。
5. 用户强制加载的 Skills 与 Agent 按需加载的 Skill。
6. 带 citation 的 Knowledge 检索结果。
7. 最近 ToolResultEnvelope 和可延迟读取的 artifact URI。
8. token budget、检索轮次和工具超时约束。

长输出不会完整塞入模型上下文。系统保留摘要、关键事实、结构化字段、Evidence 引用和 `artifact_uri`；模型需要细节时再通过资源读取工具执行 head、tail、range、grep 或 JSONPath。

### 6.3 决策上下文的四种来源

Context Assembly 刻意保留四种不同来源，而不是将它们合并成一段“增强 Prompt”：

| 来源 | 提供什么 | 生命周期 | 使用约束 |
| --- | --- | --- | --- |
| Knowledge | 可引用的技术事实、标准和关系 | 跨任务长期维护 | 只能辅助推理，不能证明当前目标状态 |
| Skills | 测试方法、步骤、判断条件和失败边界 | 插件长期存在，经验经审核发布 | 按需或由用户强制加载，不携带旧 Evidence |
| Tool/MCP Catalog | 当前可调用能力及其 schema | 随环境和服务器审核状态变化 | 原生工具按上下文路由；MCP 工具随父服务器整体启停 |
| Observation/Evidence | 当前任务的现场结果和判定依据 | 绑定 Mission、Conversation 和 Host Run | 才能支持目标结论，旧结果可失效或被替代 |

一次典型决策会先从 Observation 识别信息缺口，再检索 Knowledge 形成候选解释，搜索 Skill 获取验证方法，最后选择原生 Tool 或已审核 MCP Tool 执行。新结果回到 Evidence Judge；成功方法可以脱敏后沉淀为 Experience Skill，但不会反向把旧结论写成新任务事实。

这种分层解决了三个常见问题：把公开资料当成漏洞证据、把整个技能库塞入上下文、以及把外部工具接入等同于无限制执行。

## 7. 工具体系

工具层的设计目标是让模型看到真实能力，同时把执行边界放在结构化契约中。完全隐藏高风险能力会限制规划；直接开放裸命令又无法稳定校验目标、参数和证据。因此系统公开能力语义，在执行前动态判断风险。

### 7.1 四层能力

| 层 | 描述 | 注册方式 |
| --- | --- | --- |
| 内置 Agent 工具 | Knowledge、Skill、资源读取、联网访问和工具发现 | 产品代码提供 |
| 原生适配器 | 对 Kali 二进制或内部执行器的结构化包装 | `configs/tool-registry.yaml` |
| Kali 能力环境 | nmap、nuclei、rustscan、fscan、Metasploit 等程序 | Kali 安装和预检 |
| 外部 MCP | 独立进程或服务提供的动态 Tool | Connector probe、只读目录刷新、服务器级批准与启停 |

`tool-registry.yaml` 不是 Kali 命令清单，也不保存 Skills 或 MCP。它声明经过审核的 adapter contract：语义参数、目标类型、阶段、风险、超时、parser、重试和动态策略。Kali 安装了某个二进制，不代表模型可以绕过 adapter 任意执行。

工具执行分为两条治理路径，两者安全模型不同：

- **确定性 bootstrap 通道**：`passive_recon`、`dns_ownership` 等由代码生成器直接构造的命令，在无 LLM 判断的自动通道中执行。它使用声明式命令策略（二进制、超时、目标类型、parser、可回退动作），失败时输出 `failure_class` 与 `repair_hint`（例如 `binary_not_allowed` → 提示 Supervisor 用 `kali_bash_exec` 在授权范围内补跑，`command_timed_out` → 建议后台执行并轮询），而不是把“名单没覆盖”当作终态失败。
- **LLM 驱动通道**：模型通过通用 shell 适配器（`kali_bash_exec`、`target_shell_command`、`local_shell_command`）和各类原生适配器执行。该通道不按二进制白名单限制模型能力，而是由 PolicyEngine 按 Scope、风险模式、动态参数和一次性 Gate 决定执行；这也让模型可以在 bootstrap 失败时自行选择等价的策略化补救命令。

### 7.2 当前工具矩阵

当前注册表包含 83 个工具契约：低风险 47 个、中风险 17 个、高风险 13 个、关键风险 6 个。

| 能力组 | 工具契约 |
| --- | --- |
| 目标发现 | `nmap_host_discovery`、`nmap_ping_sweep`、`arp_scan_discovery`、`fping_sweep` |
| 端口与服务 | `nmap_scan`、`nmap_service_scan`、`rustscan_fast_ports`、`masscan_fast_ports`、`fscan_intranet_enum` |
| Web 枚举 | `curl_http_probe`、`whatweb_fingerprint`、`httpx_probe`、`nikto_web_scan`、`ffuf_content_discovery`、`gobuster_content_discovery`、`feroxbuster_content_discovery` |
| 漏洞与 CMS 验证 | `nuclei_fingerprint`、`nuclei_safe_templates`、`sqlmap_safe_probe`、`wpscan_fingerprint` |
| Windows/内网协议 | `smbclient_enum`、`enum4linux_ng`、`netexec_protocol_enum`、`xfreerdp_connect_check`、`evil_winrm_connect_check` |
| 凭据与离线分析 | `credential_candidate_query`、`hydra_configured_credential_check`、`john_offline_audit`、`hashcat_offline_audit` |
| Exploit Knowledge | `searchsploit_lookup` |
| Metasploit | `metasploit_module_search`、`metasploit_module_info`、`metasploit_module_options`、`metasploit_check`、`metasploit_module_run`、`metasploit_exploit`、`metasploit_console_rpc`、`metasploit_workspace_state`、`metasploit_session_list`、`metasploit_session_action`、`msfrpcd_status_check` |
| 自定义验证 | `python_probe_runner`、`activemq_openwire_command_probe`、`target_shell_command` |
| Burp 分析调试 | `burp_status`、`burp_active_scan`、`burp_scan_status`、`burp_findings` |
| Kali 本地执行与文件 | `local_shell_command`、`kali_bash_exec`、`kali_bash_status`、`kali_bash_kill`、`local_file_read`、`local_file_list`、`local_file_write_artifact` |
| 工具发现与注册 | `tool_inventory_query`、`tool_registration_propose`、`tool_registration_enable` |
| Knowledge | `knowledge_search`、`knowledge_get_chunk`、`knowledge_get_section`、`knowledge_graph_expand`、`knowledge_verify_citation`、`knowledge_get_document_metadata` |
| Skills | `skill_search`、`skill_load`、`skill_unload`、`skill_suggest`、`skill_chain` |
| Agent 协作 | `agent_view_graph`、`agent_spawn`、`agent_send_message`、`agent_wait`、`agent_finish`、`agent_stop` |
| OOB 验证 | `interaction_start`、`interaction_poll` |

高风险参数不会从模型目录中永久删除。模型可以提出完整能力，由动态 Policy 根据 Scope、目标数量、速率、凭据、脚本、PoC、命令和影响参数计算风险，并按照当前模式阻止、放行或创建一次性 Gate。

通道验证工具不局限于扫描器。除 `sqlmap_safe_probe`、`nuclei_safe_templates`、`ffuf_content_discovery`、`nikto_web_scan` 外，系统还提供：`webshell_probe`（curl 非破坏性验证 webshell/命令通道回显）、`proxy_request`（经 SOCKS/HTTP 代理转发请求，用于 pivot 验证与 WAF 绕过观察）、`browser_verify`（Playwright 无头浏览器验证 XSS/重定向/登录等客户端行为）、`browser_challenge_solve`（观察级执行反爬/WAF JS 挑战：等待网络空闲、检测瑞数/Cloudflare/Akamai/AWS WAF 等挑战标记、收集 Cookie 并写入可重放 jar，供 curl/httpx 携带后继续探测）、`hydra_configured_credential_check` 与 `hydra_wordlist_brute`（已配置凭据与字典爆破，均要求人工门禁）。Burp 系列工具面向 Burp Suite Professional REST API：社区版无 REST API，因此能力按“服务就绪、接入即用”设计——配置 Pro 的 API key 后无需改动系统即可启用主动扫描与 issue 拉取。

### 7.3 ToolResultEnvelope

每次工具执行统一产生 ToolResultEnvelope，至少包括：

- 调用工具、结构化参数和目标绑定。
- 开始时间、结束时间、退出状态和超时状态。
- parser 摘要、关键事实和错误分类。
- 原始 artifact URI、hash 和资源读取提示。
- `source=observation` 或 `source=knowledge`。
- freshness、superseded_by 和是否可作为 Evidence。
- retry/repair 所需诊断信息。

旧的可刷新扫描结果在新结果出现后标为 `superseded`，不能静默驱动后续决策。

### 7.4 Burp 分析调试工具链（可选）

Burp Suite Professional 以 REST API 形式作为 Agent 的分析与调试工具链接入（依赖已授权的 Pro 实例；Community 版不提供 REST API）。设计目标不是替代 nmap/sqlmap/nuclei，而是给 Agent 一个交互式请求/响应与扫描视图：检查目标 Web 行为、发起主动扫描、轮询进度并拉取 issues，供假设生成与 Stage 2 验证使用。

### 7.5 出网回调验证通道（OOB Interaction）

盲注、SSRF、盲 XSS、XXE 外带和命令注入出网这类“看不到响应”的漏洞，需要 Collaborator 式回调端点来取得决定性证据。控制面内置一个轻量交互监听器（默认 `127.0.0.1:19090`，可用 `--interaction-callback-port` 调整，公网可达地址通过 `--interaction-callback-public-url` 声明），每次 `interaction_start` 生成随机 token 与回调 URL，目标发起的任何请求按 method/path/query/来源 IP/请求体摘要记录；`interaction_poll` 按 token 取回记录作为 Evidence。配置 `--interaction-callback-dns-domain cb.example.com`（并把该域的 NS 指向 Kali）后，还会启用 UDP DNS 回调监听（默认 53 端口）：`interaction_start` 同时返回 `<token>.cb.example.com`，纯 DNS 外带（盲 XXE、部分 SSRF）以 DNS 查询方式落库。监听器有界（token 与记录数量上限、请求体截断、不落盘敏感内容），Agent 只在授权目标内使用回调地址，提示词与 Evidence 契约都要求回调记录必须与 token 精确匹配才算确认。

接入形态：

- 配置：`configs/runtime.defaults.yaml` 的 `integrations.burp`（`enabled`、`base_url` 默认 `http://127.0.0.1:1337`、`api_key_env` 默认 `NETSEC_BURP_API_KEY`）。API key 写入本地秘密环境，不落配置明文。
- 工具：`burp_status`（safe_mode 可读）、`burp_active_scan`（对单个已批准 URL 发起主动扫描；manual_review 门禁 + scope 校验，dry-run 只预览不发送流量）、`burp_scan_status`（safe_mode 可读）、`burp_findings`（safe_mode 可读，拉取 issues 作为候选输入）。
- 数据流：Agent 在 Stage 2 验证通道上发起 `burp_active_scan` → 用 `burp_scan_status` 轮询 → 用 `burp_findings` 拉取 issues；issues 属于候选/分析输入，绑定到已批准目标并由 Evidence Judge 校准后才可作为报告证据。
- 降级：Burp 未启用或不可达时，工具返回结构化的 `burp_unavailable` 依赖错误并附修复提示，不影响其余工具链；未安装 Pro 的部署可以直接忽略该能力组。

## 8. 风险、Scope 与人工审核

系统只保留三种风险模式：

| 模式 | 行为 |
| --- | --- |
| `safe_mode` | 只执行低风险、低影响动作；高风险动作被阻止 |
| `manual_review` | 模型可以规划全部能力，高风险动作生成用户可见 Gate |
| `open_mode` | Scope 内允许模型自行决定全部行为，仍保留审计和证据判定 |

人工审核不是一个全局弹窗，而是绑定 Mission、Conversation、Graph node 和具体动作的 `Action Request`。Gate 显示目标、工具、参数摘要、风险、预期效果、证据要求以及批准后将进入的节点。批准只消费一次；刷新或重启后未处理 Gate 必须仍可恢复。

常见 Gate 包括 Scope 确认、Host 启动、高风险工具、Checkpoint 恢复/Fork 和 Experience Skill 发布。

### 8.1 失败归因与自愈重试

不是所有失败都需要人工确认。Worker 报告经过失败归因后分为两类：需要操作者权限的类别（Scope 变更、Provider/密钥、配额、本地环境与 sudo、人工 Gate）保持人工边界；可以在任务内自愈的类别则由平台自动重试，而不是生成“等待用户确认”的修复卡片。

自愈类别包括：`output_contract`（模型输出契约被拒绝，例如 `web_output_contract_rejected`、`structured_output_invalid`）、`knowledge_skill`、`evidence_gap` 和 `runtime_retry`。平台对同一任务做有界自动重试（输出契约最多 3 次，其余类别最多 2 次），每次重试把上次拒绝原因注入下一次模型上下文，并清除阻塞标记使任务重新可认领；重试预算耗尽后才会暴露一个可审计的 `ready_for_retry` 候选，而不是 `awaiting_user`。Host 阶段的高风险动作和真正的操作者决策点不受此规则影响。

## 9. Knowledge、RAG 与知识图谱

Knowledge 的作用不是给模型增加一段背景文本，而是提供可维护、可引用、可失效的长期事实层。模型参数中的知识无法确认版本，聊天中的资料无法跨任务治理，简单向量库也难以表达文档生命周期和实体关系，因此系统把原始对象、权威版本、检索投影和图谱投影分开管理。

内置 Knowledge 提供 OWASP API Security Top 10 与 CWE Top 25 等轻量审查资料；向量/全文索引健康时走混合检索，索引降级或未同步时自动回退到内置文件投影，确保 Stage 1 上下文仍能获得可引用背景。CVE 情报经 `cve` MCP（VulnCheck/AttackerKB）按需检索，与现场指纹组合成候选假设，但不会自动升级为观察证据。

### 9.1 数据职责

| 组件 | 权威职责 |
| --- | --- |
| 对象存储 | 保存原始 PDF、Word、Markdown、HTML、文本及其 hash；原始文件是内容源 |
| PostgreSQL | 文档、版本、chunk、引用、生命周期、摄取任务和投影状态的权威记录 |
| pgvector | 同一权威 chunk 的 `bge-m3` 1024 维稠密向量与 ANN 检索 |
| OpenSearch | 同一权威 chunk 的 BM25 文本投影，不重复保存向量 |
| Neo4j | 审核通过的实体关系投影，不是文档权威存储 |

SQLite 用于 Windows 初验和轻量 fallback。成熟 Kali 部署使用 PostgreSQL/pgvector、OpenSearch 和 Neo4j；OpenSearch 与 Neo4j 都可从 PostgreSQL 权威状态重建。

### 9.2 摄取与更新

```text
upload / URL / prepared source
  -> object version + content hash
  -> parser and text cleanup
  -> document-aware chunking
  -> PostgreSQL version/chunk transaction
  -> pgvector embedding projection
  -> OpenSearch BM25 projection
  -> entity/relation candidate extraction
  -> human review
  -> Neo4j projection
```

解析层优先使用 MarkItDown，并按格式使用 pypdf、pdfplumber、python-docx、HTML 清洗和编码修复。切分不是单一固定窗口：普通文档采用标题/段落语义边界和父子 chunk，代码使用 Tree-sitter 按函数/类切分，超长段落才退回带 overlap 的 token 窗口。

更新、停用、回滚和 reindex 通过文档版本和投影状态协调。先提交 PostgreSQL 权威版本，再由幂等投影任务更新 pgvector、OpenSearch 和 Neo4j。旧版本在所有检索通道中统一失效；失败投影进入可重试状态，不能出现一边 active、一边 stale 而无记录。

图谱候选是随文档版本重算的派生 lane：抽取以单个 chunk 为单元调用模型，带次数有界的自动重试；单个 chunk 失败只标记该 chunk 的部分覆盖，不会丢弃同文档其余候选。模型常见的字段别名在进入契约前被归一化，缺少可引用原文 span 的实体/关系按不可引用拒绝，而不是阻塞整批。候选按置信度与 span 校验自动进入 confirmed / candidate / rejected；新版本发布时替换该 source 的全部旧版本候选，避免跨版本残留。抽取结果（含部分失败明细）写入 ingestion job 的复制状态，即使 reindex 延迟也可见；人工 Confirm 后触发后台重建，确认候选并入 Neo4j 投影。投影写入采用有界事务批次，可从 PostgreSQL 权威状态整体重建。

后台维护把摄取任务恢复作为独立快循环，任何 queued/retry 任务在数秒内被拾起，不受慢速 URL/目录刷新周期拖累；URL 与目录刷新仍按固定周期有界执行。

### 9.3 检索

Agent 根据当前节点生成受约束查询，可执行 Query Rewrite、术语扩展和元数据过滤。检索通道包括：

- OpenSearch BM25。
- pgvector HNSW 语义检索。
- PostgreSQL 元数据和精确引用查找。
- Neo4j 1 至 2 hop 有界扩展。

结果先使用 RRF 融合，再由 TEI `BAAI/bge-reranker-v2-m3` 对有限候选执行 cross-encoder 重排，并支持相邻 chunk 和父 section 补全；候选过少或重排不可用时回退到确定性 RRF 顺序。查询嵌入按查询文本缓存并按 provider 熔断：后端超时后进入有界降级窗口，期间直接走词法/BM25 通道，不让慢嵌入阻塞上下文组装。每个结果必须带 source version、chunk hash、citation 和 ranking trace。单次会话设置总检索轮次、token 预算、超时和熔断，防止 Agent 无限检索。

知识库检索可按任务整体关闭：任务级 `enable_knowledge` 显式指定时优先，否则继承最新 intake 计划意图（`knowledge_enabled`），最后回退 Agent 运行时默认值。关闭后上下文组装跳过查询改写、嵌入与重排，Knowledge 通道返回空，Skills、MCP 与原生工具不受影响；适合本地嵌入/重排较慢或任务不需要知识背景时提升上下文组装速度。

### 9.4 Knowledge 不是 Evidence

Knowledge、联网资料和 MCP 公共情报统一标记为 `source=knowledge`、`evidence_eligible=false`。只有绑定批准目标且来自实际工具执行的现场结果才可标记为 `source=observation`。Evidence Judge 和报告生成器必须保留此区分。

这条边界使 RAG 可以积极参与假设生成和工具选择，却不会因为检索到一篇 CVE 文档就把当前目标判定为存在漏洞。

### 9.5 资产图与知识图谱的关联

控制面把每个任务的资产、服务、候选发现和攻击路径同步到 Neo4j：`NetsecAsset / NetsecService / NetsecFinding / NetsecAttackPath` 节点与 `ASSET_RELATION / ASSET_HOSTS_SERVICE / ASSET_HAS_FINDING / ASSET_IN_PATH` 边按 engagement 命名空间隔离，并按技术栈与风险词把资产节点 `RELATES_TO` 到已有 `KnowledgeEntity`。由此知识图谱不再只是文档实体图，而是与攻击面图连通的跨域图：`attack-graph:expand` 支持从资产出发按 1..N 跳查询“资产 → 服务 → 发现 → 路径 → CVE/技术文档”的完整链路。同步在评估落库、覆盖更新和攻击路径提交后自动触发，失败只记录事件不阻塞流程。

## 10. Skills 设计

Skill 保存的是“如何做”，Knowledge 保存的是“已知什么”。测试方法通常包含操作顺序、前置条件、验证标准和失败分支，用文档 chunk 检索很难保持完整步骤；反过来，把标准、CVE 和产品资料都写成 Skill，又会使方法目录膨胀并失去版本管理。因此二者使用不同生命周期和加载方式。

系统只维护两类 Skill：

| 类型 | 来源 | 使用方式 |
| --- | --- | --- |
| 技能插件 | 用户创建、外部下载或精选包 | Agent 先读 name/description，再搜索并懒加载正文 |
| 测试经验 | 成功 Mission 自动沉淀 | 用户在 Skills 页审核发布，新任务开始前显式加载 |

普通插件放在 `skills/<package>/SKILL.md`。目录刷新时自动发现，无需用户维护总索引。大型集合可以提供 `.netsec-skill-index.json`；当前 CyberStrike 子集包含 27 个操作型 Skill 和 125 个 OWASP WSTG Skill，另含一组精选实战 Skill：`waf-challenge-bypass`（瑞数/Cloudflare/Akamai 等反爬挑战）、`captcha-challenge-handling`（验证码/2FA/OTP 等验证墙）、`credential-leak-search`（GitHub/OSINT 公开凭据泄露检索与单次受控登录）、`spa-js-surface-mapping`（JS 重型/SPA 页面网络面与 API 端点挖掘）、`exposed-source-and-config-discovery`（.git/.env/备份/Swagger/Actuator 泄露）、`file-upload-validation`（上传通道的扩展名/类型/魔数校验探测）、`fp-check`、`insecure-defaults`、`variant-analysis`。系统只常驻轻量元数据，`skill_load` 时才读取单个正文和引用资源。

Skill 工具语义：

- `skill_search`：按名称、description、tag、CWE 或分类搜索元数据。
- `skill_load`：读取一个 Skill 正文并注入当前运行上下文。
- `skill_unload`：释放非强制 Skill 内容。
- `skill_suggest`：根据当前发现推荐下一步 Skill。
- `skill_chain`：为可能的验证链检索多个候选，但仍逐个加载。

用户在任务开始前选择的 Skill 属于 forced context，不会被自动卸载。Stage 1 的覆盖与候选发现还会自动派生强制 Skill：例如 `waf_blocked` 覆盖或 WAF 指纹注入 `waf-challenge-bypass`，SSRF 候选注入 `attack-ssrf`，JWT 候选注入 `attack-jwt`，登录/认证候选注入 `wstg-athn-01`，越权/授权候选注入 `wstg-authz-01` 与 `attack-idor-automation`，验证码/2FA/OTP 信号注入 `captcha-challenge-handling`，凭据/泄露/OSINT 信号注入 `credential-leak-search`，SPA/JS/源码映射信号注入 `spa-js-surface-mapping`，`.git`/`.env`/备份/Swagger 信号注入 `exposed-source-and-config-discovery`，上传信号注入 `file-upload-validation`，使下一阶段直接携带方法正文而不是依赖模型主动搜索。Experience Skill 不默认进入 Agent 自动搜索目录，避免把特定目标经验误用为通用事实。旧任务 Evidence 不会随 Skill 迁移到新任务。

技能插件提供跨目标的通用方法；Experience Skill 保存从成功 proof-loop 中提炼的局部经验。后者需要用户审核，是因为自动沉淀必须去除目标、凭据和偶然环境条件，并明确哪些步骤可以复用、哪些结论必须重新验证。

## 11. MCP 设计

MCP 是外部能力边界，不是另一套 Knowledge 或 Skill 格式。它适合接入独立部署、由其他团队维护或运行时动态变化的服务；原生 Tool Runtime 则适合产品直接维护、需要稳定 parser 和执行策略的 Kali 能力。

MCP 用于连接系统外部的工具服务，不替代原生 Tool Runtime。服务器配置包括 transport、启动命令或地址、允许角色、允许阶段、密钥白名单、风险和服务器批准状态。

```text
connector configured
  -> process probe
  -> tools/list
  -> atomically refresh the read-only tool catalog
  -> operator reviews the server source / role / phase / risk
  -> approve and enable the MCP server
  -> all current and future discovered tools become available
  -> unified ToolResultEnvelope
```

Kali 默认准备 GitHub Security、CVE 和 OSINT 三个 stdio connector。MCP 服务器是审批边界，工具不单独审核；服务器批准并启用后，后续目录变化自动继承服务器决定。子进程只接收该 connector 允许的环境变量，模型 API Key 不会透传。MCP 公共情报按 Knowledge 处理，不能自动升级为目标观察证据。

MCP Tool 一旦随父服务器可用，也会进入统一 ToolResultEnvelope 和 Evidence 流程。MCP 不再设置逐工具或逐角色、逐阶段审批；服务器批准并启用后，完整目录对 Agent 可见。Scope、系统全局风险模式和必要的 Action Request 仍在每次实际调用时判断，因此服务器级批准不会形成绕开运行时策略的第二执行通道。

## 12. Evidence Judge 与报告

Evidence Judge 是测试编排的反馈部件，不只是报告阶段的质量检查。它在执行过程中判断当前观察是否支持假设、是否需要降级、刷新或补充验证，并把结果反馈给下一轮规划。

证据判定遵循以下顺序：

```text
planned -> attempted -> observed -> candidate -> validated
                                      -> command primitive -> L4 -> L5
```

banner、版本匹配、公开 CVE、Knowledge citation、工具退出码为零和模型自述都不能独立证明漏洞成立。高等级结论必须能回到目标现场 observation、artifact 和判定依据。

报告生命周期为：

```text
live_summary -> draft -> in_review -> final
                            final(old) -> superseded
```

实时摘要用于任务过程，不等于正式报告。草稿可编辑和补充，提交审核后进入 `in_review`，最终确认后成为 `final`；后续最终版本发布时旧版本标记为 `superseded`，审计链仍保留。

报告因此是 Evidence 状态的可读投影，而不是对聊天记录进行一次新的自由总结。结论、资产路径、工具产物和修复建议都能回到对应引用。

## 13. Checkpoint、Resume 与 Fork

恢复设计服务于长时间、分支多且工具成本高的测试过程。它避免因页面刷新、模型失败或控制面重启而重复已经完成的扫描，也允许用户从同一证据基础比较不同验证策略。

LangGraph Checkpoint 保存图状态和已完成节点引用。Pause 停止领取新节点；Continue 恢复同一分支；Resume 从指定 Checkpoint 恢复同一 Mission；Fork 从持久 Checkpoint 创建并存 Conversation 分支。

Fork 必须满足：

- 原会话和新会话同时保留。
- 新分支记录 parent conversation、source checkpoint 和 branch id。
- 新分支的消息、工具调用、报告和后续 Checkpoint 不覆盖原分支。
- 已消费的一次性 Gate 和已经完成的工具调用不会因为恢复被伪造为未执行。

Checkpoint 用于恢复同一任务，Skill 用于在新任务中复用方法，两者不能互换。

## 14. Web 产品结构

| 页面 | 用户任务 |
| --- | --- |
| Agent Cockpit | 新建会话、发送任务、查看消息/工具/Observation/Gate 和当前状态 |
| 任务中心 | 管理全部 Mission，执行暂停、继续、Fork 和切换 |
| 资产 | 审核候选、查看来源关系和 Web Surface、创建 Handoff |
| Host | 查看 L1-L5、Evidence Judge、Reflection 和 Checkpoint |
| 报告 | 阅读、审核和管理报告版本 |
| Knowledge | 上传/抓取、版本、检索、reindex 和图谱候选审核 |
| Skills | 管理技能插件和测试经验，为新任务选择 forced Skill |
| 设置 | 模型、角色路由、风险、数据库、Embedding、搜索、图谱、MCP 和工具环境 |

Agent Cockpit 的中间时间线只展示与当前 Conversation 相关的用户消息、Agent 计划、Tool call、Observation、Evidence Judge、Reflection 和 Gate。右侧状态栏只表达当前 Mission 的阶段、Agent、正在运行的工具、待确认项、Evidence 数量、Knowledge/Skill 状态和下一步。内部 worker 字段默认进入高级详情。

Web 采用 key-based i18n；切换中文时产品文案应为中文，切换英文时应为英文，专业名词和协议名可以保留原名。

## 15. 配置与秘密管理

| 路径 | 职责 |
| --- | --- |
| `configs/runtime.defaults.yaml` | 只读产品默认值和 Kali bootstrap 基线 |
| `configs/tool-registry.yaml` | 只读原生工具契约 |
| `runtime/config/` | Web 保存的系统、模型和 MCP 当前配置 |
| `runtime/secrets/` | 数据库、模型、MCP 和集成密钥 |
| `runtime/state/` | SQLite fallback、运行状态和动态注册信息 |

Web 不改写仓库内默认配置。数据库、Embedding、搜索、图谱和对象存储属于重启生效配置；保存后由 UI 明确提示受控重启和必要的 reindex。正常部署不要求用户在每次启动前手工 export 大量环境变量。

## 16. 持久化与恢复

PostgreSQL 是 Kali 产品部署的推荐控制面和 Knowledge 权威数据库。SQLite 保留给 Windows 初验、单元测试和轻量 fallback。控制面通过 append-only 事件和投影恢复 Mission、Conversation、Gate、报告和运行状态；LangGraph checkpointer 恢复 thread/branch；动态 Agent 协作图同样由 `agent_graph.*` 事件重建，重启不会丢失子任务血缘和未消费消息。

需要备份的权威数据包括：

- PostgreSQL 数据。
- Knowledge 原始对象。
- 运行 Evidence 和最终 artifact。
- 已发布 Experience Skills。
- `runtime/config` 和 `runtime/secrets`。

OpenSearch 和 Neo4j 是可重建投影，但生产使用仍应配置快照和恢复流程。

## 17. 安全边界

- 目标必须来自用户明确输入或经用户批准的候选资产。
- Scope 约束在工具执行前再次校验，不能只依赖 Prompt。
- 密钥不写入 Git、不进入模型上下文、不透传给无关 MCP。
- 原始工具输出和 Evidence 按目标、Mission、Host Run 隔离。
- Human Gate 是一次性、可审计且可恢复的决定。
- Knowledge 与 observation 严格区分。
- Skill 不携带客户目标、凭据、原始 Evidence 或会话转录。
- Web/API 默认只监听回环地址，首次 Kali 部署通过 SSH tunnel 访问。

## 18. 通道级测试状态与验证锚点（ChannelTestJournal / FADE / Canary）

长周期测试的可靠性不取决于模型上下文能装多少，而取决于状态能否在模型
上下文之外稳定持久化：事件回放昂贵，模型记忆不可靠，Agent 必须能随时回答
“这个通道试过什么、卡在哪、证据是什么、下一步做什么”。为此，系统把
“通道级测试状态”设计为一等持久对象，并把“验证锚点”从模型自述迁移到
可独立确认的 canary 信号上。

### 18.1 ChannelTestJournal

每个攻击通道（Stage 1 交接的 URL/finding，或 Host 服务）在
`channel_journal` 中拥有一份持久条目：

- 通道身份：`channel_id`、类型（web/host）、目标、finding_id、归属
  engagement；
- 尝试历史：每次工具执行投影为一条 attempt（工具、状态、失败分类、
  envelope、证据引用、耗时）；
- 结论状态：verdict（confirmed/refuted/deferred/unresolved）与
  next_action（下一步建议）；
- 失败归因：`failure_modes` 聚类与 `dominant_failure_mode`；
- 相关性分组：`correlation_group`（同 host/WAF/登录边界共享状态）；
- 难度信号：FADE 四维评估结果。

投影是幂等的：同一 tool-loop turn 重放不会产生重复 attempt；终态轮次的
`channel_verdicts` 自动更新 verdict、证据引用与 next_action。Worker 每一轮
通过提示词获得紧凑摘要（shared blockers、优先级通道、难度），不把完整
历史塞进上下文。

### 18.2 FADE：失败归因难度引擎

FADE 在任务难度评估（TDA）四维信号（水平线估计、证据置信、上下文负载、
历史成功率）之上增加了两类 TDA 没有的信息：

1. **失败归因**：不只说“难”，还说“卡在 waf_blocked / auth_required /
   timeout / 404”等具体 blocker；planner 据此换工具、换方法或升级通道，
   而不是盲目放弃。
2. **相关性感知**：同一 correlation group 的通道共享 blocker 状态，
   系统级 `shared_blockers` 汇总告诉 planner“这个 WAF 挑战覆盖了 30 个
   通道，先解决一次挑战”，避免每个通道各自烧预算。

通道优先级由 `value_score`（证据置信 × 成功史 + 探索红利 − 已耗成本）
显式排序，形成探索/利用平衡的调度队列。

### 18.3 双通道 Canary 验证锚点

Canary 是 Agent 嵌入授权目标的唯一不可预测值（参数、请求头、Cookie、
文件、存储或 OOB 回调）。判定规则：

- `active`：已生成、未观察到；
- `seen`：在单一通道观察到（响应/错误页/存储/日志），仅作为强候选；
- `confirmed`：在 ≥2 个独立通道观察到，或通过 OOB 交互回调观察到
  （OOB 天然独立）；
- `expired/revoked`：不再参与判定。

Evidence Judge 只接受 canary 命中（或其它 parser 结构化证据）作为
“confirmed”输入；模型自述“看起来成功”不构成证据。该设计把 XBOW 的
canary 思想扩展为显式多通道追踪，是系统抗假阳性的核心机制。

### 18.4 与编排的关系

ChannelTestJournal 是 Stage 2 编排（ChannelGraph 看板、结构化转向指令、
价值驱动的并行调度、学习闭环）的数据基础；Canary 是 Evidence Judge 与
PoC 契约的判定锚点。二者与既有 EvidenceStore、interaction 回调通道、
Skill 蒸馏机制共同构成“状态外部化、验证独立化、经验沉淀化”的执行闭环。

## 19. 工程验证策略

工程验证与产品中的证据原则保持一致：测试不能只证明接口返回成功，还要证明状态推进、工具执行、人工中断、引用和恢复语义一致。Recorded provider 与 fake tools 用于复现模型 tool-loop，Kali 实机则验证外部依赖和真实工具行为，两者承担不同层次的证据。

验证分为四层：

1. 静态验证：Python compileall、TypeScript typecheck、i18n key 检查和 production build。
2. 单元/契约验证：Scope、Policy、工具 parser、Graph、Knowledge、Skills、MCP、报告和恢复。
3. 录制回放：recorded provider 配合 fake tools 验证真实 tool-loop，不用规则 planner 冒充模型。
4. Kali 实机：真实 LiteLLM、数据栈、Ollama、MCP、原生工具和授权目标端到端验证。

除测试层外，产品内提供独立的演示/回放通道：以 `demo_mode=true` 创建的 Engagement 是演示项目（Scope 页面提供“演示模式”入口，默认 `example.test`），嵌入式 Worker 对该项目强制使用录制模型回复（`configs/replay/demo-full-flow.json`）并禁用真实工具执行（`execute_tools=false`），因此不产生任何真实流量、不依赖模型密钥与外部工具；时间线、任务与证据展示和真实项目一致。演示项目与真实项目隔离：标记随 engagement 持久化，Worker 按项目决定运行配置，演示证据不进入正式报告。

Windows 验证可以证明工程结构和理论流程收口，但不能替代 Kali 工具版本、外部服务、真实模型和真实授权目标验证。完整步骤见 [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)。
