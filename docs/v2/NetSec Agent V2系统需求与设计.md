# NetSec Agent V2 系统需求与设计

状态：V2 开发源文档  
适用分支：`codex/v2-development`  
基线：`v1.0.0` / `codex/v1-maintenance` 保持稳定  
更新规则：新增需求先登记到 `docs/v2/需求与决策日志.md`，再同步本 SDD、实施计划、接口契约、验收矩阵、实现状态，最后修改代码。

## 1. 产品定位

NetSec Agent V2 是面向授权安全测试的智能渗透测试平台，产品定位更接近成熟红队/ASM + Pentest Agent，而不是简单的 IP 扫描渗透 harness。V1 已具备面向单 IP/单目标的 L1/L2/L3、PoC、Command Primitive、L4/L5、EvidenceStore、SessionStore、checkpoint、ScopeGuard、PolicyEngine、Human Gate 和 `present` 支线；V2 补齐真实外部入口阶段，重点覆盖 Web/API/管理入口/云暴露面发现、归属边界判断、非破坏性 Web 安全候选验证，再把批准后的目标交给 Host Pentest Agent 深测，并把知识库、Skill、多 Agent、联网检索、Web 控制面和统一证据体系升级为平台能力。

V2 的目标不是把几个开源项目直接拼接成新外壳，而是形成 NetSec 自己的系统：参考 PentAGI、Strix、PentestAgent 的成熟实现，选择性复用代码、接口模式和产品经验，最终落到可维护、可审计、可扩展的一方平台。

V2 默认入口由 LLM/Supervisor 根据用户意图和目标形态选择起点：域名、组织、CIDR、ASN、URL 等外部入口优先进入 Web/ASM 阶段，先完成归属、CDN/WAF、共享 IP、第三方 SaaS、跨域跳转等边界判断，再由 Web Agent 形成 Web surface、安全候选和推荐路径；用户明确给出并批准的 IP、IP:port 或具体 service 可以直接进入 Stage 2 Host review/handoff。平台在两类路径上都保持目标锁定、证据、审计、配额和高危 gate，不用硬编码规则替代模型的入口判断。

## 2. 总体流程

```text
Domain / CIDR / ASN
  -> Engagement 与授权输入
  -> Web Asset Intelligence Agent
  -> 资产归一化、归属分析、Web 攻击面识别
  -> 用户确认 Scope、资产和测试配额
  -> 主动 Web 探测与非破坏性验证
  -> 用户选择一个或多个目标
  -> Host Pentest Agent（V1 能力适配）
  -> L1/L2/L3 -> PoC -> Command Primitive -> 可选 L4/L5
  -> 统一证据、报告、Knowledge 更新与 Skill 沉淀
```

AI 负责资产分析、路径规划、工具编排、失败归因和修复；用户负责资产确认、高风险路径和影响目标决策；平台负责 Scope、配额、策略、证据、审计、恢复和安全边界。

## 3. 核心需求

| ID | 需求 | 验收重点 |
| --- | --- | --- |
| R-V2-001 | 建立一方 NetSec Control Plane，而不是完整 fork/rebrand upstream | 仓库中有自己的平台结构、契约、SDD、UI/API 规划；upstream 只作为选择性复用来源 |
| R-V2-002 | 增加 Web Asset Intelligence Agent | 根域名/CIDR/ASN 能进入被动发现、资产归一化、归属分析、Web surface 和安全验证 |
| R-V2-003 | 候选资产必须经用户确认后才能主动测试 | 未批准资产、共享 CDN IP、跨域跳转、超配额动作被阻断 |
| R-V2-004 | 将 V1 包装为 Host Pentest Agent 服务 | V2 通过 `PentestHandoff` 调用 V1，V1 无需理解资产发现内部状态 |
| R-V2-005 | 每个目标独立 Host run | 证据、checkpoint、模型预算、高危审批互不混用 |
| R-V2-006 | 建立 PostgreSQL/pgvector Knowledge/RAG | 知识可导入、更新、停用、重建索引、回滚，结论带引用 |
| R-V2-007 | 建立受控联网检索 | 网络内容保存 URL、获取时间、hash、TTL、引用，并作为不可信知识处理 |
| R-V2-008 | 建立完整 Skill 生命周期 | 成功路径自动生成草稿，脱敏、去重、评测、审查后发布；checkpoint 与 Skill 独立 |
| R-V2-009 | 使用真实多 Agent/worker 协作 | Supervisor、Web workers、Host Agent、Knowledge、Skill Distiller、Evidence Judge 通过契约交流 |
| R-V2-010 | 升级模型与预算管理 | 角色级 provider/model/budget/fallback 配置，默认继承主模型，支持 DeepSeek、Ollama 和备用模型 |
| R-V2-011 | 建立成熟 Web 产品界面 | Engagement、资产图、审批、实时事件、Host runs、Evidence、Knowledge、Skill、报告都可在 UI 中操作 |
| R-V2-012 | 保持 V1 与 `present` 兼容 | `present` 调用冻结 legacy runtime；V1 行为与输出不因 V2 默认入口变化而漂移 |
| R-V2-013 | 统一证据与报告 | Stage 1 和 Stage 2 证据都通过 Evidence Judge 绑定目标、来源和成功层级 |
| R-V2-014 | 完整开发治理 | SDD、计划、状态、ADR、upstream manifest、NOTICE、验收矩阵随实现同步更新 |
| R-V2-015 | Web 可配置模型供应商与本地 key | Operator Console 能配置 provider/model/base URL/API path/auth env/API key；key 不进入前端响应、命令、普通事件或 git |
| R-V2-016 | Kali 工具链可迁移可预检 | 部署文档列出 Web 安全与 Host 渗透所需工具、安装方式、验证命令和缺失影响 |
| R-V2-017 | 智能基础设施要提升 Agent 有效性 | Knowledge、Skill、状态、多 Agent、上下文和工具调用管理必须降低噪声、减少无用功、提高推进效率 |
| R-V2-018 | V2 默认路径必须体现 ASM/Web 入口先行，并允许明确授权的 direct Host 起点 | Web UI/API 能验证域名/组织/CIDR/ASN/URL → Web/ASM → 用户确认 → Host 深测，也能验证 IP/IP:port/service → 批准 → direct Host review；Host handoff 精确阻断未完成 Web assessment 覆盖的 Web/domain 目标，不阻断已批准 direct IP/service |
| R-V2-019 | 仓库拓扑必须清晰且目标无关 | `deploy/knowledge/packages/runtime` 等目录职责明确；固定 lab 清单不作为产品默认输入；生成物、运行物、参考资料和真实 scope/secrets 不进 git |
| R-V2-020 | Host/V1 运行环境必须配置驱动 | Metasploit RPC、模型、OSINT 和集成参数从 `configs/`/Web runtime 配置下发，CLI/MCP/Web Host scheduler 行为一致，避免反复手工 `export` |
| R-V2-021 | LLM 引导必须动态平衡自治与约束 | Agent Context Pack 提供阶段目标、自治模式、可探索空间、状态跃迁证据、漂移信号、停止条件和恢复动作，避免过度限制或完全放任 |
| R-V2-022 | 系统必须能自检实现与设计目标的符合度 | Operator Console 和 API 能输出 expected-vs-implemented Conformance 报告，列出能力状态、证据、偏差、下一步和对应需求/计划/验收引用 |
| R-V2-023 | Web 必须能管理长任务 Agent 会话 | Operator Console 能查看多个 Agent session，单个 session 可暂停、继续、分叉，并能追踪 root task、模型 route、上下文窗口、事件、checkpoint、证据和 Worker Pool 联动状态 |
| R-V2-024 | 用户任务、会话与执行实例必须严格分层和隔离 | Engagement 只保存授权与 Scope；Stage 1/每个 Host 目标分别形成 Mission；Conversation、Graph Run、Runtime Task、ActionRequest、Evidence 和 Report 均携带稳定归属 ID；多目标 Handoff 创建多个可见 Host 会话，切换/Fork 不串事件或 Gate |

## 4. 控制面架构

V2 采用一方 NetSec Control Plane。控制面提供 Engagement、Scope、资产、审批、事件、报告、Knowledge、Skill 和 Agent run 管理。实现上优先使用本仓库代码组织和可替换服务边界，参考 PentAGI 的 React UI、GraphQL/实时事件、PostgreSQL/pgvector、知识管理、Docker、在线搜索、Langfuse、OpenTelemetry 等能力。

产品对象采用明确分层：`Engagement` 是不可变 Scope snapshot、授权、配额和资产图的容器；`Mission` 表达一次用户可见测试意图，类型包括 Stage 1 Web/ASM 与 Stage 2 Host；`Conversation` 是 Mission 的人机交互入口，Primary 与 Fork 分支共享授权事实但拥有独立消息游标和 Graph Run；`Graph Run`/`Host Run` 是可 checkpoint、resume、fork 的执行实例；`Runtime Task` 只作为内部 worker 工作单元，不与用户任务并列展示。所有事件、ActionRequest、Evidence、Memory、Knowledge/Skill 选择和 Report projection 必须至少能追溯到 Mission，并在存在会话或执行实例时携带对应 ID。

Stage 1 选择多个目标后，控制面为每个目标建立独立 Host Mission、Primary Conversation、Host subgraph thread 和隔离 Host run。Stage 1 会话保留 Handoff 结果与子任务跳转；Host 会话继承只读 Scope snapshot、目标绑定、Handoff、Knowledge/Skill 与 Evidence refs，但后续状态、人工 Gate、checkpoint、工具观察和报告互不串线。明确 IP/IP:port/service 的自然语言入口可直接创建 Stage 2 Mission，不要求先创建 Stage 1 Mission。

首发控制面建议结构：

```text
apps/web/                 # NetSec Web UI
services/api/             # Control Plane API
services/web-intel-agent/ # Web Asset Intelligence Agent
services/host-agent/      # V1 Host Pentest adapter
packages/contracts/       # 版本化数据契约
knowledge/                # 审核后的内置知识与清单
skills/                   # approved 内置 Skills
deploy/                   # compose、migration、本地启动器
docs/v2/                  # SDD、计划、ADR、状态与验收
```

当前仓库可逐步演进到该结构；V1 `agent/` 保持 Host Pentest Agent 原语义，但内部不合理的硬编码、手工环境依赖和不成熟 Agent 设计可以在 V2 分支中改良。`present` 是兼容保护边界，必须单独回归。

仓库拓扑保持目标无关：固定靶机清单不再放在顶层 `lab/`、测试 fixture 或历史 archive 中作为默认运行来源；真实授权范围进入本地复制配置、Web Scope 配置、Knowledge/Evidence 记录或运行态数据库。测试如需 manifest，应在临时目录运行时生成脱敏样例。部署脚本归属于 `deploy/scripts/`，运行态 DB、证据、缓存、Skill 草稿、联网页面和模型缓存归属于 ignored `runtime/`、`artifacts/` 或外部存储。

## 5. Web Asset Intelligence Agent

该 Agent 是 V2 新增主线，负责域名/组织级 Web 攻击面构建和非破坏性验证。它不执行 RCE、破坏、主机控制或影响动作。

工作阶段：

| 阶段 | 能力 | 关键输出 |
| --- | --- | --- |
| 被动发现 | 证书透明度、subfinder、amass、WHOIS/ASN、被动 DNS、搜索引擎、可选商业 OSINT | `candidate` 资产与来源 |
| 归一化 | 域名、子域名、IP、CIDR、ASN、URL、证书、服务身份去重与合并 | 资产主键、来源聚合、置信度 |
| 关系建图 | `resolves_to`、`cname_to`、`belongs_to_asn`、`certificate_names`、`redirects_to`、`hosts_service` | 资产关系图、Web service observations |
| 归属判断 | CDN/WAF/云厂商、共享 IP、跨域跳转、通配 DNS、第三方 SaaS | 所有权置信度与边界风险 |
| 第一次门控 | Web UI 批量审批资产、调整配额 | 已批准 Scope 与主动探测预算 |
| 主动探测 | httpx、tlsx、wafw00f、cdncheck、naabu/Nmap、katana、截图、header/TLS/技术栈识别 | Web surface、技术栈、存活入口 |
| 攻击面识别 | 路径爬取、登录页、后台、API、GraphQL/OpenAPI、管理入口、云暴露面、公开文件和弱配置入口 | Web/API surface、入口分类、暴露面信号 |
| 安全验证 | Nuclei safe templates、暴露面、管理入口、公开文件、弱配置、常见 Web 漏洞族信号 | 候选漏洞与 L3 前置证据 |
| 推荐 | 基于技术栈、WAF、服务与漏洞族调用 Skill/RAG | 推荐 Skill 与知识引用 |

默认分层配额：被动候选 10,000；DNS 验证 5,000；HTTP 探测 500；端口扫描 100；深度测试目标 5。调高必须经过用户确认。

输出为 `AssetAssessmentPackage`，包含资产快照、批准 Scope、解析快照、Web surface、技术栈、证据引用、漏洞候选和建议测试路径。

主动 Web 探测必须由已批准资产触发，并按 `http_probe` 配额执行。首发实现采用可审计的 probe profile：默认 dry-run 展示 httpx/tlsx/wafw00f/cdncheck 等安全命令；操作者显式确认后才由本地 runner 执行。Probe 结果汇总为最新 Web assessment，记录实际覆盖的资产 ID、结构化 `WebServiceObservation` 和 `hosts_service` relations，供 Web UI 展示和 Stage 2 handoff 使用。真实执行产生的 stdout/stderr、命令元数据和退出状态会写入 ignored runtime evidence artifact，并通过 `EvidenceReference.artifact_uri` 与 `artifact_hash` 引用。Nuclei 只允许 `NucleiSafeTemplatePolicy` 控制的 safe profile：默认 severity 限定在 info/low/medium，包含 exposure/misconfig/tech，排除 rce/dos/intrusive/exploit/bruteforce/fuzz/oast 等标签；输出只作为候选/L3 前置证据，不产生 Host 控制结论。被配额或 profile 截断、未实际纳入 assessment 的资产不能进入默认 Host handoff。

## 6. Host Pentest Agent

Host Pentest Agent 是 V1 的稳定服务适配层。它接收 `PentestHandoff`，将批准资产转换为 V1 可理解的 direct target、authorized scope、service findings、hypotheses、evidence references、Skill、风险模式和授权快照。

V1 继续负责端口/服务复核、漏洞假设、Metasploit/PoC、proof-loop、Command Primitive、L4/L5 和报告证据。V2 首发硬验收终点为可验证 Command Primitive；反馈型 L4 与 L5 保持现有能力并保留原有人机门控。

Host run 在控制面中分为 `prepared` 与 `start` 两个显式用户动作。`prepared` 只生成 `PentestHandoff`、V1 invocation、隔离 namespace 和审计事件；`start` 才由 scheduler 启动 Host 进程。`handoffs:preview` 与 `host-runs:prepare` 使用 Stage2-ready 语义：Web/domain/URL 目标需要最新 Web surface assessment 覆盖；用户明确输入并批准的 IP、IP:port 或具体 service 可作为 direct Host target，不强制补 Web assessment。V2 scheduler 不追加 `--execute` 或 `--confirmed`，也不允许从 V2 启动 `present` legacy path。高风险执行仍由 Risk Mode、PolicyEngine、ScopeGuard 和 Human Gate 决定。

模型 provider 元数据由 Web/API 配置并映射到 V1 CLI 的 `--provider`、`--model`、`--base-url`、`--api-path`、`--auth-env` 参数；API key 作为本地 runtime secret 注入 Host Agent 子进程环境，不写入 invocation 命令。V2 模型配置采用“全局默认 + 角色 Profile”的结构：Supervisor、Web Asset Intelligence、Host Pentest、Knowledge、Skill Distiller、Evidence Judge 均可配置 provider/model/base URL/API path/auth env、temperature、上下文/输出 token 限制、每 run token 预算、工具调用上限和 fallback chain。角色默认继承全局 provider，允许覆盖部分字段或使用完全独立 route；控制面只返回 env 名称、configured 状态、有效 route、预算和 fallback 健康，不返回 key 值。Host handoff、Agent Context Pack、Readiness 和 Web 控制台均以角色级 resolved profile 为准，使模型能力、预算和运行 gate 与具体 Agent 职责绑定。Host runtime 已消费角色 Profile：`max_context_tokens` 驱动运行上下文裁剪，`max_tool_calls` 在真实工具执行前形成结构化预算反馈和审计事件，fallback chain 在 primary provider 失败或 route 不可用时切换备用模型并记录 route 审计；`per_run_token_budget` 已基于真实 LLM usage 累计变成跨 turn 硬预算，预算耗尽时在下一次模型调用前写入 `llm_run_token_budget_deferred`、生成 checkpoint，并把 budget/route/usage 快照暴露给恢复视图与统一报告。

Host Agent 的成熟化改良包括配置驱动的 integration 环境。Metasploit RPC 默认通过 `configs/runtime.defaults.yaml` 的 `integrations.metasploit` 声明 adapter、host、port、uri、ssl、username、password、workspace、timeout、auto-start 和可选 password env；本地实验默认密码为 `netsec-pass`，如环境变量存在则覆盖配置值。控制面可通过 `--runtime-config <path>` 读取本地复制配置。CLI、Tool Runtime、Workbench 和 Web Host scheduler 都先应用该配置，再允许临时参数或 Web secret 覆盖。这样操作者可以在本地配置或 Web/launcher secret 注入中维护 Metasploit、模型与后续 OSINT 凭据，避免每次手工 export，同时保留 ScopeGuard、PolicyEngine、Risk Mode 和 Human Gate。

`present` 始终调用冻结的 V1 legacy runtime，行为与输出保持不变。

## 7. Knowledge 与联网

Knowledge 使用 PostgreSQL/pgvector 作为生产知识库，默认本地 `bge-m3` embedding，云端 embedding 可选。首批语料包括 ATT&CK、CVE、CWE、CAPEC、工具文档、Strix Skills、项目 playbook、V1 文档和已发布实验 Skills。

联网能力统一经过 Knowledge Gateway。V2 当前默认使用 `direct_http`：用户给出 URL 时直接 HTTP 获取网页；普通查询可走无 API 的 HTML 结果页获取可引用链接；不要求 Bing、Tavily、SearXNG 等搜索 API Key。网络内容必须保存 URL、获取时间、hash、TTL、引用和可信度标签，并作为不可信知识进入 RAG；Agent 输出知识结论时必须携带来源引用。

Web UI 支持知识导入、更新、停用、重建索引、版本比较和回滚。

## 8. Skill 生命周期

Skill 采用 Strix 风格 Markdown + YAML frontmatter，并增加 NetSec 字段：适用条件、证据要求、风险、版本、状态、来源 run、脱敏状态和评测记录。

成功路径由 Skill Distiller 自动生成草稿，内容包括推理模式、工具能力序列、失败原因、修复方法和证据标准。草稿经过目标脱敏、secret 检查、证据校验、重复检测、离线评测和安全审查。用户在 Web UI 审核后发布；只有 `approved` Skill 可被新任务检索。

checkpoint 用于恢复同一任务；Skill 用于全新任务复用经验。二者在数据、界面和检索入口中保持独立。

## 9. 多 Agent 与上下文

平台级 Supervisor 负责阶段调度、用户中断、任务状态和资源预算。Web Asset Agent 内部使用真实专业 worker：Passive Recon、DNS/Ownership、Web Surface、Technology/WAF、Safe Validation。Host Pentest Agent 作为 Stage 2 Agent 服务运行，复用 V1 已验证能力，同时把上下文、Knowledge/Skill、Tool Runtime、模型预算和恢复链路迁入统一 V2 agent substrate。Knowledge、Skill Distiller、Evidence Judge 是共享服务，不直接拥有攻击工具。

Agent 间只通过版本化 handoff schema、event schema 和 evidence references 交流。禁止共享无限制原始上下文、工具密钥或未脱敏运行证据。

上下文与工具调用管理必须服务于有效推进，而不是把所有资料堆给模型。V2 后续实现需要具备：

- 状态图驱动的任务焦点：明确当前处于资产发现、归属确认、Web surface、候选验证、Host handoff、proof-loop 或报告阶段。
- 工具上下文裁剪：只向模型暴露当前阶段可用、已授权、配额允许且与目标相关的工具能力。
- 知识与 Skill 检索边界：按技术栈、服务、漏洞族、风险模式、证据要求和新鲜度过滤，并携带来源引用。
- 失败归因与修复闭环：区分工具缺失、参数错误、网络失败、依赖缺失、目标不适用、证据不足和策略阻断。
- 修复动作候选与决策队列：失败归因先沉淀为 `repair_plan` 和 `AgentActionCandidate`，标明需用户确认、可安全重试、profile/readiness 建议和恢复指令；用户可对候选动作 approve、reject 或 mark completed，所有变化写入 append-only 事件；ready Web 动作可生成只读 retry preview，预先检查资产状态、配额、工具可用性和 dry-run 命令规划；用户显式触发 safe retry 后才执行 Stage 1 非破坏性 Web probe，并把新证据、新失败和状态变化继续写入审计事件；Host 终态失败、证据同步失败/跳过和可恢复 checkpoint 会进入同一 Action Queue，提供 Focus Host run、Sync evidence、Prepare resume 等操作员动作，但 Host 的再次启动、RCE/L4/L5 仍保持原有人机门控；当前仍不自动扩大 scope、不自动改本地环境、不自动越过 preview/用户动作执行 retry。
- 动态自治边界：每次 Agent 运行前生成 Guidance Policy / Autonomy Envelope，明确当前阶段允许模型自主探索的空间、必须满足的状态跃迁证据、漂移信号、停止条件和恢复动作。Web Agent 默认偏向 bounded exploration，允许在已批准资产内补齐 Web surface；Host Agent 默认偏向 evidence-driven proof loop，允许基于当前证据选择验证策略，但不能跳过 ScopeGuard、PolicyEngine、Risk Mode 或 Human Gate。开发/实验场景允许 operator override 到 `lab_expansive`，用于放宽模型假设探索、工具替换和分叉恢复，但不改变实际执行 gate。工具/MCP 调用前可通过 proposal pre-flight 评估动作提案，返回 allow、needs evidence、needs user gate、drift repair 或 block，并把缺失证据与恢复建议反馈给模型。重复失败、证据停滞、目标漂移、工具越界或高风险动作会触发 action candidate、checkpoint 或用户确认，而不是靠硬 prompt 直接卡死模型。
- 多 Agent 交互约束：worker 输出结构化事实、候选、证据引用和不确定性，Supervisor 决策是否进入下一阶段或请求用户确认。

## 10. Web 产品

首发 UI 以操作台为第一屏，不做营销页。核心页面包括 Engagement 创建与 Scope 配置、资产表格、资产关系图、来源追踪、批量审批、配额调整、Web surface、技术栈、WAF/CDN、漏洞候选、两阶段流程图、实时事件、Host run、checkpoint、分支、高风险审批、Evidence Explorer、Knowledge 管理、Skill 审核、模型配置、Conformance 符合度报告和统一报告。Alpha Evidence Explorer 展示 Stage 1 Web assessment 的 target-bound evidence refs、artifact URI/hash、证据类型和可信度，也展示 Host evidence sync 历史、sync 详情、恢复胶囊、artifact 摘要和失败/恢复 Action Queue 入口。Conformance 报告面向开发维护和验收沟通，区分已满足、部分满足、缺失和需要 Kali/真实 LLM 实机验证的能力，避免 alpha/offline 能力被误判为生产完成。

默认只绑定 `127.0.0.1`。非回环访问必须启用认证。模型供应商配置可在 Web 中编辑；key 进入本地 ignored secret 文件或后续 Keyring/Vault，不返回前端、不进入普通数据库字段、不写入命令行。API、OSINT、模型凭据最终由本地启动器从系统 Keyring/Vault 注入容器；数据库与前端不保存明文。

## 11. 开源复用规则

PentAGI、Strix、PentestAgent 是参考和选择性复用来源。复用策略如下：

| 项目 | 作用 | 复用边界 |
| --- | --- | --- |
| PentAGI | 控制面、实时事件、知识库、搜索、观测、Docker 产品经验 | 参考架构和局部代码模式；不完整 fork，不直接作为最终控制面 |
| Strix | Web 安全 Agent、sandbox、Agent graph、Markdown Skills、工具链经验 | 优先适配接口和复用可分离模块；扩展不足时最小文件级复用 |
| PentestAgent | MCP 子 Agent、worker pool、RAG 工具筛选、conversation fork | 参考交互和隔离模式；其内存 RAG 不作为生产知识库 |

所有复制或改写的 upstream 文件必须记录到 `THIRD_PARTY_NOTICES.md` 和 `docs/v2/upstream-manifest.md`。未登记不得合入。

## 12. 安全边界

V2 只面向用户拥有、授权、隔离的实验室或明确授权资产。被动发现结果默认是候选资产；主动探测、高风险利用、凭据测试、RCE、L4、L5 都必须经过 Scope、Policy、Risk Mode、Quota、Denylist 和 Human Gate 检查。

证据判定继续遵守 V1 原则：不拿 banner 当 RCE，不拿 `attempted` 当成功，不拿单独 lookup 当 L4。Command Primitive、反馈型 L4 与 L5 影响独立判定，所有关键结论必须有目标绑定和证据引用。

## 13. 版本与发布

`v1.0.0` 和 `codex/v1-maintenance` 保持稳定。V2 在 `codex/v2-development` 集成，使用 alpha、beta、rc 标签。V2 Beta 先作为独立入口运行；验收通过后再设为默认入口。
