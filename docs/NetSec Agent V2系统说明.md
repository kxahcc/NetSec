# NetSec Agent V2 系统说明

## 1. 系统定位

NetSec Agent V2 是一个面向授权安全测试的 Web Agent 平台。它把资产发现、Web 攻击面分析、主机验证、证据判定、报告和经验沉淀放在同一个任务体系内，由大模型负责路径决策，LangGraph 负责状态推进，工具运行时负责实际执行，Web 控制台负责配置、交互和审计。

系统处理的核心问题是：安全测试很少是一条固定命令链。一次发现会改变后续假设，工具失败可能意味着环境问题、参数错误或假设本身不成立，高风险动作还需要在具体上下文中交给用户决定。因此 V2 将测试建模为持续更新的“目标、观察、假设、动作、证据”循环，而不是预先写死的扫描流水线。

系统的主要入口是 Web UI。CLI 和部署脚本只用于环境安装、维护、回放和故障诊断。

适用场景包括：

- 自有域名、CIDR、ASN 和 Web/API 资产的授权攻击面测试。
- 明确 IP、端口或服务的主机阶段验证。
- 靶场、实验网络和安全研发环境中的漏洞复现。
- 安全知识、测试方法和成功路径的长期积累。
- 需要人工审核、证据追溯和任务恢复的长时 Agent 工作流。

系统不用于无授权目标，也不把模型输出、公开漏洞资料或工具 banner 直接当作漏洞成立证明。

## 2. 主要设计变化

V2 相对于普通扫描控制台或一次性对话式工具，主要增加了以下结构：

| 关注点 | 常见简单实现 | V2 的处理方式 |
| --- | --- | --- |
| 测试推进 | 按固定顺序执行命令 | 根据当前状态、观察和证据条件选择下一节点 |
| 长任务 | 请求结束后状态分散在日志中 | Mission、Conversation、Graph Run 和 Checkpoint 持久化 |
| 工具结果 | 把 stdout 直接交给模型 | 生成 ToolResultEnvelope、artifact 和 Evidence 引用 |
| 漏洞结论 | 版本匹配或工具命中即报告 | 区分 attempted、candidate、validated、Command Primitive、L4 和 L5 |
| 人工介入 | 全局开关或临时弹窗 | Gate 绑定具体目标、动作、风险和后续节点 |
| 上下文 | 把聊天、文档和工具输出混在一起 | 区分会话状态、Knowledge、Skill、Observation 和 Evidence |
| 复用 | 复制旧命令或整段会话 | 方法沉淀为 Skill，事实进入 Knowledge，执行状态由 Checkpoint 恢复 |

这套结构的作用不是增加流程层级，而是让 Agent 在每一步都能回答三个问题：当前已经知道什么、下一步为什么这样做、结论由什么证据支持。

### 2.1 Knowledge、Skills、MCP 和工具的分工

四者同时存在，是因为它们解决的是不同问题：

| 能力 | 回答的问题 | 典型内容 | 是否直接产生目标证据 |
| --- | --- | --- | --- |
| Knowledge | “关于这个技术或现象，已有事实是什么？” | 文档、标准、CVE 背景、历史研究、实体关系 | 否 |
| Skills | “遇到这类问题，应该怎样检查和验证？” | 测试步骤、判断条件、失败边界、成功经验 | 否 |
| MCP | “当前系统之外，还有哪些可调用能力？” | 外部搜索、情报、专用服务或组织内部工具 | 取决于工具，但公共资料默认否 |
| Tool Runtime | “现在对批准目标实际执行什么？” | Kali 工具、内部适配器、脚本和目标侧操作 | 可以，需绑定目标和观察结果 |

它们在一次 Agent 决策中的协作关系通常是：

```text
当前任务状态与现场 Observation
  -> 检索 Knowledge 补充背景和候选解释
  -> 搜索或加载 Skill 获得验证方法
  -> 从原生 Tool 或已批准 MCP 服务器的工具目录中选择执行能力
  -> 产生新的 Observation 和 artifact
  -> Evidence Judge 校准结论
  -> 成功路径可沉淀为 Experience Skill
```

Knowledge 不代替现场验证，Skill 不携带旧任务证据，MCP 不绕过 Tool Policy。三者共同扩展 Agent 的认知、方法和能力，但最终结论仍由当前任务的 Observation 与 Evidence 决定。

## 3. 产品形态

V2 的用户界面由八个主要工作区组成：

| 工作区 | 用途 |
| --- | --- |
| Agent | 创建会话和任务，查看模型消息、工具调用、观察结果、人工确认和当前状态 |
| 任务中心 | 管理全部用户任务，执行暂停、继续、Fork 和任务切换 |
| 资产 | 审核候选资产、查看关系与 Web 攻击面、准备 Host Handoff |
| Host | 查看主机阶段 L1-L5、Evidence Judge、Checkpoint 和恢复状态 |
| 报告 | 阅读实时摘要、草稿、审核中和最终报告 |
| Knowledge | 维护文档、URL、检索索引、引用和知识图谱 |
| Skills | 管理技能插件和测试经验，向新任务加载 Skill |
| 设置 | 配置模型、风险模式、数据后端、Embedding、MCP 和工具环境 |

左侧会话列表管理 Conversation，任务中心管理 Mission。两者不是同一个对象：一个任务可以有主会话和多个 Fork 会话，一个 Engagement 可以包含多个 Stage 1 或 Host 任务。

## 4. 核心工作流

```text
授权目标
  -> Agent 理解需求并提出计划
  -> 用户确认 Scope、风险模式和任务配置
  -> Stage 1 资产发现与归属分析
  -> 范围内候选默认自动批准（可关闭自动批准后逐个审核）
  -> Web/API 攻击面评估与安全验证
  -> Stage 1 覆盖摘要与攻击路径
  -> 选择目标并创建 Host Handoff
  -> Host Agent 执行 L1-L5 验证
  -> Evidence Judge 判定证据等级
  -> 报告草稿、审核和最终版
  -> 成功路径沉淀为 Experience Skill
```

明确 IP、IP:port 或服务可以直接创建 Host 任务，不强制先经过域名资产发现。系统仍会建立 ScopePolicySnapshot，限制工具只能作用于用户批准的目标。

这条流程不是只能向前运行的固定管线。Evidence 不足时可以回到验证节点，工具失败时可以进入 Reflection，用户可以暂停、恢复或从 Checkpoint 创建 Fork；报告和 Skill 则从同一组持久状态和引用中产生。

图执行按 Worker 代际推进，而不是一轮跑完全部节点：先物化 `passive_recon`/`dns_ownership` 发现代，等 worker 完成后才进入 Web 评估代（`web_surface`/`technology_waf`/`knowledge_retriever`/`skill_loader`，评估记录出现后追加 `safe_validation`），覆盖与安全验证完成后再产出 `stage1.summary` 和 Host 目标选择。服务节点失败时图停留在原节点等待重试，不会以“completed”的名义跳过尚未执行的工作。

## 5. 两阶段任务模型

### 5.1 Stage 1：资产攻击面识别

Stage 1 处理域名、URL、CIDR、ASN 和 Web/API 入口，主要包括：

- 规范化用户输入并建立授权边界。
- 被动子域、DNS、ASN、证书和公开信息发现。
- CDN、WAF、共享基础设施和第三方 SaaS 边界判断。
- Web 服务、技术栈、路径、API、管理入口和登录面的识别。
- 对每个表单/查询参数/JSON·XML 输入/上传端点记录候选攻击通道（channel_type、url、param、method），类别覆盖 SQLi、XSS、命令注入、SSTI、路径遍历、XXE、SSRF、开放重定向、文件上传等。
- 低风险安全验证、候选漏洞整理和逐通道验证计划。
- 攻击路径关联（`attack_correlator`）把资产、服务、技术栈、WAF/CDN 和候选发现综合成结构化攻击链假设。
- 资产关系图、来源和置信度记录。

发现的资产默认是 candidate。默认部署会按 intake 已确认的 Scope 自动批准范围内候选（子域、URL、由其解析出的 IP 和服务），范围外候选自动拒绝；只有显式关闭自动批准（`auto_approve_candidates=false`）时才出现逐个人工审核门禁。无论哪种方式，主动探测和 Host Handoff 都只作用于已批准资产。

单独设置 Stage 1，是为了先解决“目标是谁、是否属于 Scope、哪些服务值得继续”的问题。域名发现经常会触及 CDN、共享 IP 和第三方服务，如果直接进入主机验证，容易把候选资产和授权目标混为一谈。

新任务不会一创建就出现“证据摘要”或“选择 Host 目标”。正确的事件顺序是先看到发现 worker 被创建并运行，再看到 Web 评估 worker，覆盖记录完成后才出现 Stage 1 摘要与 Host 交接选择；摘要中的攻击路径由 `attack_correlator` 异步增强，不阻塞交接。

### 5.2 Stage 2：Host 验证

Host 阶段围绕一个批准目标运行独立 proof-loop：

| 阶段 | 含义 |
| --- | --- |
| L1 | 复核端口、服务、协议和可达性 |
| L2 | 建立漏洞假设和验证顺序 |
| L3 | 完成低影响、安全验证 |
| PoC Strategy | 选择验证工具、模块、脚本或自定义探针 |
| Command Primitive | 证明目标侧命令、会话、回读或回调能力 |
| L4 | 验证稳定控制能力和目标侧反馈 |
| L5 | 在授权范围内验证有界影响 |

每个层级都需要相应 Evidence。模型可以决定工具和验证路径，但不能绕过 Scope、风险模式、Human Gate 和 Evidence Judge。

Host Mission 按单个批准目标隔离，使服务观察、漏洞假设、工具产物和高风险 Gate 都能绑定到同一证据命名空间。Stage 1 与 Stage 2 通过版本化 Handoff 传递上下文，而不是共享一段无法核验的聊天摘要。

## 6. Agent 角色

| 角色 | 主要职责 |
| --- | --- |
| Supervisor | 理解用户目标、编排任务、选择阶段和处理跨阶段决策 |
| Web Asset Intelligence | 资产发现、边界判断和 Web Surface 分析 |
| Host Pentest | 主机服务验证、漏洞假设和 L1-L5 proof-loop |
| Knowledge | Query Rewrite、知识检索和图谱候选提取 |
| Evidence Judge | 判断 attempted、candidate、validated、Command Primitive、L4 和 L5 |
| Skill Distiller | 从成功任务提取可复用测试经验 |
| Skill Reviewer | 辅助检查 Skill 的证据、脱敏、适用条件和发布质量 |

所有角色可以继承默认模型，也可以在 Web 中配置独立 provider、模型和高级参数。模型调用统一经过 LiteLLM 路由。

角色拆分不是为了模拟组织结构，而是为了给不同决策配置不同上下文、工具和输出契约。资产边界判断、Host 验证和证据校准需要的输入不同；把它们放在一个无限上下文的通用 Agent 中，容易出现工具越权、阶段混淆和结论升级过快。

Supervisor 内部还承担 Planner 子角色：首轮输入先产出含 `execution_steps` 的结构化执行计划（Scope 确认 → 发现 → Web 评估 → 验证 → 摘要 → Host 交接 → 深测 → 报告），任务中追加或纠正指令通过 `operator-intake:amend` 重新做意图识别与目标提取，新目标必须经确认卡才能进入范围，澄清类信息直接并入后续规划回合。

在固定角色之上，系统还提供动态子 Agent 协作：Supervisor 或其他 Agent 可以在任务执行中发现“目标太大或需要专精”时，通过 `agent_spawn` 创建带父任务血缘的子 Agent，子 Agent 继承父级的授权范围、风险模式和预算；`agent_send_message` 负责 Agent 间消息，`agent_wait` 在等待时释放租约且不消耗模型轮次，`agent_finish` 把结构化完成报告投递给父 Agent，`agent_stop` 支持级联停止。Cockpit 右侧的 Agent 协作图会实时展示这棵任务树，控制面重启后从事件流自动恢复。

`agent_spawn` 支持引用系统级专家 Profile（`configs/subagent-profiles.yaml`，如 `subdomain_recon`、`web_surface_prober`、`sql_injection_validator`、`xss_validator`、`evidence_reviewer`、`knowledge_deep_dive`），由 Profile 决定角色的 worker 契约、建议技能与工具提示，模型仍负责具体任务与是否拆解。

消息投递给正在执行模型调用的 Agent 时会中断当前调用，任务保持可认领并在下一轮处理收件箱；同一 Engagement 默认启用 4 个并行 Worker（可用 `--agent-worker-max-parallel` 调整），让多个子 Agent 真正同时执行，而 LangGraph 的图推进仍保持串行。是否拆分子 Agent 由模型根据任务性质自主决定，系统只在工具与提示词层面提供能力。

## 7. 系统对象

| 对象 | 说明 |
| --- | --- |
| Engagement | 一个授权项目，保存 Scope、资产、配额、任务和结果集合 |
| Mission | 用户级任务，类型为 Stage 1 或 Host |
| Conversation | 用户与 Agent 的交互分支，分为主会话和 Fork |
| Graph Run | LangGraph 的一次持久执行 |
| Runtime Task | Graph 释放给 Agent Worker 的单个工作节点 |
| Host Run | 某个 Host Mission 的底层执行记录 |
| Action Request | 等待用户批准或拒绝的操作 |
| Evidence Reference | 指向原始观测、工具产物和判定依据的引用 |
| Report Revision | 报告实时摘要或某个持久版本 |

用户通常只需要理解 Engagement、Mission、Conversation、资产、Gate、报告和 Skill。Graph Run、Runtime Task 和底层事件放在时间线或高级详情中。

## 8. 风险模式

系统只保留三种产品模式：

| 模式 | 行为 |
| --- | --- |
| `safe_mode` | 只执行低风险、低影响操作；高风险动作不执行 |
| `manual_review` | 模型可以提出全部能力，高风险动作必须由用户审核 |
| `open_mode` | Scope 内允许模型自行决定全部行为，保留审计和证据判定 |

模式不会删除模型可见的工具能力。工具是否执行由目标范围、动态风险、当前模式和一次性 Gate 共同决定。

## 9. 工具体系

系统把工具分为四层：

1. Agent 内置工具：Knowledge、Skill、在线访问、资源读取和工具发现。
2. 原生适配器：`configs/tool-registry.yaml` 中的结构化 Tool contract。
3. Kali 二进制：nmap、nuclei、rustscan、fscan、Metasploit 等实际程序。
4. 外部 MCP：独立服务器发现的工具；审核整个服务器后，其只读目录整体向指定 Agent 可用。

当前 Tool Registry 包含 86 个工具契约（低风险 50、中风险 17、高风险 13、关键风险 6），覆盖资产发现、Web 枚举、主机枚举、漏洞验证、通道验证（webshell/proxy/browser，含 `browser_challenge_solve` 观察级 WAF/反爬挑战处理）、出网回调验证（`interaction_start`/`interaction_poll`，支持 HTTP 与 DNS 两种回调）、跨主机攻击链编排（`attack_chain_view`/`attack_chain_advance`）、本地脚本、目标命令、Windows 协议、Metasploit、Burp Pro 可选接入、Knowledge、Skills 和 Agent 协作（`agent_view_graph`、`agent_spawn`、`agent_send_message`、`agent_wait`、`agent_finish`、`agent_stop`）。Cockpit 的 HTTP 交互历史面板会展示 Agent 对目标发起的 curl/httpx/nuclei/ffuf/browser 等请求记录，形成类 Burp 的审计轨迹。

工具结果统一进入 ToolResultEnvelope。长输出保存为 artifact，模型上下文只保留摘要、关键事实、Evidence 引用和可按需读取的资源 URI。

这样设计使模型选择的是“能力和语义参数”，而不是拼接任意 Shell 字符串；同时又保留完整工具能力，由 Scope、动态风险和 Gate 决定是否执行，而不是通过隐藏参数限制模型判断。

确定性自动通道（如被动发现的 subfinder/amass/dig 命令生成器）使用声明式命令策略约束；命令失败会带出 `failure_class` 和 `repair_hint`，Supervisor 可以据此改用策略化的通用 shell 补救，而不是把“名单没覆盖”当成终态。

## 10. Knowledge 与知识图谱

推荐的 Kali 数据栈为：

| 组件 | 职责 |
| --- | --- |
| PostgreSQL | 文档、版本、chunk、任务、引用和生命周期的权威数据 |
| pgvector | `bge-m3` 1024 维向量和 ANN 检索 |
| OpenSearch | BM25 文本检索，不重复存储向量 |
| Neo4j | 审核通过的实体和关系图投影 |
| 对象存储 | 原始 PDF、Word、Markdown、HTML 和文本文件 |
| Hugging Face TEI | 使用 `BAAI/bge-reranker-v2-m3` 重排有限融合候选，不保存检索向量 |

Knowledge 支持文件上传、URL 抓取、自动刷新、停用、回滚、重新索引和引用验证。检索组合 BM25、pgvector、元数据和图谱通道，先使用 RRF 融合，再由 TEI 对有限候选重排。Knowledge 被标记为 `source=knowledge`，只能辅助推理；工具现场结果标记为 `source=observation`，才能作为目标证据。

Knowledge 解决的是跨任务长期事实不能只依赖模型参数和聊天上下文的问题。文档版本、chunk、citation 和图谱关系都可以更新和失效，使 Agent 能引用具体来源，也能在资料变化后重建检索结果。

内置精选提供 OWASP API Security Top 10 与 CWE Top 25 等轻量审查资料。向量/全文索引健康时走混合检索；索引降级或尚未同步时，Agent 上下文自动回退到内置文件投影，避免 Knowledge 通道被空检索清空。CVE 情报由 `cve` MCP（VulnCheck/AttackerKB）按需补充，作为 `source=knowledge` 辅助“指纹 → 已知漏洞”映射，不自动升级为现场观察证据。

图谱候选由 Knowledge 角色按文档版本生成：抽取按 chunk 隔离失败并保留部分覆盖，字段别名与引用 span 在校验前归一，缺少原文引用的候选被拒绝而不会阻塞整批；新版本发布替换该 source 的全部旧候选。候选经人工确认后触发后台重建并入 Neo4j，抽取状态（含部分失败）始终在文档 job 记录中可见。检索侧，查询嵌入带缓存并按 provider 熔断降级到 BM25，重排不可用时回退确定性排序，保证慢后端不会拖住 Agent 上下文组装；后台维护以独立快循环优先恢复摄取任务，URL/目录刷新周期有界且不阻塞任务拾取。

知识库检索可按任务关闭：任务级 `enable_knowledge` 优先，其次 intake 计划意图，最后 Agent 运行时默认值；关闭后 Agent 上下文不再等待嵌入/重排，Skills 与 MCP 能力保持可用，适合需要提速或不需要知识背景的任务。

## 11. Skills

系统维护两类 Skill：

| 类型 | 来源 | 默认使用方式 |
| --- | --- | --- |
| 技能插件 | 用户创建、外部下载、精选安全 Skill | Agent 搜索 name/description，按需读取正文和资源 |
| 测试经验 | 成功任务自动沉淀 | 用户审核发布后，在新任务开始前显式加载 |

普通插件放在 `skills/<name>/SKILL.md`，无需人工维护总索引。大型集合可以提供 `.netsec-skill-index.json`，先搜索轻量元数据，再懒加载单个正文。当前仓库包含 152 个 CyberStrike 索引 Skill 和 4 个普通精选 Skill（含 WAF/反爬挑战处理）。

Skill 解决的是“方法如何复用”，而不是“事实如何存储”。它保留测试步骤、前置条件、判断标准和失败边界，允许 Agent 按需加载；Experience Skill 则把已经验证过的工作方法从具体目标和旧证据中脱敏出来，供后续任务显式复用。

系统还会根据已批准资产的 `waf_blocked` 覆盖、WAF 指纹和候选发现族，自动把对应攻击 Skill（例如 `waf-challenge-bypass`、`attack-ssrf`、`attack-jwt`）作为强制内容注入执行上下文，而不是等待模型自行调用 `skill_load`，从而保证下一阶段从方法正文开始而非仅凭名称推理。

## 12. MCP

MCP 用于接入系统外部的工具服务。默认 Kali 配置准备 GitHub Security、CVE 和 OSINT 三个 stdio 连接器。

服务器配置保存后不会立即暴露给模型。系统先执行只读 probe，保存 `tools/list` 目录；用户审核服务器来源、启动方式和完整能力目录后，批准并启用整个服务器。其当前及以后发现的全部工具继承这一决定，不再逐工具审核或限定 Agent 角色与阶段。

每个 MCP 子进程只接收该连接器允许的密钥，模型 API Key 不会被透传。

MCP 解决的是外部能力变化速度快、部署边界不同的问题。它允许系统在不修改原生 Tool Registry 的情况下接入外部服务，同时以服务器批准、角色/阶段限制、风险模式和统一结果封装保持与内置工具一致的审计边界。

## 13. 证据与报告

系统区分以下状态：

- 计划调用不等于工具已执行。
- 工具执行不等于漏洞成立。
- banner、版本或 CVE 匹配只形成候选。
- check、目标回读、会话、回调和 before/after 观测对应不同证据等级。
- Knowledge citation 不能代替目标观测。

报告生命周期为：

```text
live_summary -> draft -> in_review -> final
                            -> superseded（被后续最终版本替代）
```

最终报告包含 Scope、资产路径、Web Surface、Host 攻击链、Evidence、工具产物、修复建议和审计记录。

报告不是在任务结束后重新总结聊天记录，而是对持久 Evidence、资产关系、Handoff 和判定状态的阅读投影。这减少了“模型在报告阶段重新解释事实”造成的结论漂移。

## 14. 恢复和分支

- Pause 停止任务继续领取新节点。
- Continue 从当前 Graph 状态继续。
- Checkpoint 保存可恢复位置。
- Resume 恢复同一任务。
- Fork 从持久 Checkpoint 创建并存 Conversation 分支。
- 控制面重启后从 PostgreSQL 或 SQLite 恢复任务和 LangGraph 状态。
- 可自愈的失败（输出契约、知识/技能、证据缺口、普通运行时重试）由平台自动重试：输出契约最多自动纠正 3 次，其余类别最多 2 次，失败原因会注入下一次模型上下文；只有重试预算耗尽或真正需要操作者权限时才出现人工修复卡片。

Checkpoint 用于恢复同一个任务，Skill 用于在新任务中复用经验，两者语义不同。

## 15. 配置与部署

产品默认值位于 `configs/runtime.defaults.yaml`，工具契约位于 `configs/tool-registry.yaml`。Web 保存的非秘密配置进入 `runtime/config`，密钥进入 `runtime/secrets`。正常启动不需要预先 export 大量变量。

设置中心按层次管理运行时配置：模型与角色模型路由决定“用哪个模型思考”；子 Agent 专家 Profile（`runtime/config/subagent-profiles.json`）决定 `agent_spawn` 可引用的专家、其工具集与轮次上限；Agent 运行时上限（`runtime/config/agent-runtime.json`，含并行子 Agent 数与任务/轮次预算）由嵌入式 Worker 每次轮询读取，保存后即时生效；MCP 连接器在设置页探测、批准并启用后，其工具以 `external_mcp:<server_id>:<tool_name>` 进入 Agent 工具目录，受角色安全策略与风险模式门禁约束。

Windows 用于开发和静态验证，Kali 用于真实模型、数据库、MCP 和安全工具验证。完整安装步骤见 [Kali部署与人工验证指南](./Kali部署与人工验证指南.md)。

## 16. 演示模式

Scope 页面提供“演示模式（回放，无真实流量）”入口，创建 `demo_mode=true` 的演示项目（默认 `example.test`）。演示项目的模型使用录制回复（`configs/replay/demo-full-flow.json`），工具执行被禁用，流程展示与真实项目一致但不产生真实流量、不消耗模型密钥；演示项目与真实项目隔离，演示证据不进入正式报告。

## 17. 通道级测试状态与验证锚点

Stage 2 长测试的可靠性建立在“状态外部化”之上：每个攻击通道（URL/finding
或 Host 服务）在 `channel_journal` 中拥有持久状态——尝试历史、证据引用、
verdict、失败归因（dominant failure mode）、相关性分组（同 host/WAF 共享
blocker）、难度信号与 next_action。每次工具执行自动投影为通道 attempt，
终态轮次的 `channel_verdicts` 自动更新结论；投影幂等，重放不产生重复。
Worker 每轮通过提示词获得紧凑摘要，恢复任务不依赖模型记忆或事件回放。

验证锚点使用双通道 Canary：Agent 在授权目标中嵌入唯一不可预测值，只有
在 ≥2 个独立通道（响应/存储/错误页/日志）或 OOB 交互回调中观察到该值，
才把 finding 升级为 confirmed；单通道命中只作为强候选。Evidence Judge
不接受模型自述作为证据。Canary 生命周期（生成/嵌入/追踪/过期/撤销）由
`canaries` 存储与对应端点管理，并写入审计事件。

该设计是 Stage 2 编排（ChannelGraph 看板、结构化转向、价值驱动的并行
调度）与学习闭环（失败归因 → skill 推荐/蒸馏）的数据基础。详细设计见
《系统设计白皮书》第 18 章与《能力增强路线图》。

## 18. 相关文档

- [系统设计白皮书](./NetSec%20Agent%20V2系统设计白皮书.md)
- [用户使用手册](./NetSec%20Agent%20V2用户使用手册.md)
- [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)
- [能力增强路线图](./NetSec%20Agent%20V2能力增强路线图.md)
