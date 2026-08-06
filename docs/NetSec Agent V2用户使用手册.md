# NetSec Agent V2 用户使用手册

## 1. 使用前提

NetSec Agent V2 只用于明确授权的域名、IP、CIDR、服务、靶场或实验网络。首次完整使用应在 Kali 上完成环境部署，并使用自有测试目标验证。

系统的正式入口是 Web UI。安装、服务启动和故障诊断见 [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)。本手册从 Web 已经可以访问开始说明日常操作。

## 2. 第一次进入系统

打开 `http://127.0.0.1:8000/app/`。远程 Kali 建议通过 SSH tunnel 访问，不要直接把未启用认证的控制面暴露到网络。

首次使用按以下顺序准备：

1. 在左下角设置入口选择中文或 English。
2. 配置默认模型和 API Key。
3. 检查角色模型路由。
4. 选择风险模式。
5. 检查数据库、Embedding、TEI 重排、OpenSearch、Neo4j 和对象存储。
6. 检查 Kali 工具环境。
7. 探测 MCP 工具目录并审核整个 MCP 服务器。
8. 导入或上传 Knowledge，完成索引。
9. 检查 Skills 目录。
10. 新建会话并创建首个任务。

## 3. 设置模型

进入“设置 > 模型”。

### 3.1 Provider

选择 Provider 后填写：

- Provider 类型或 OpenAI-compatible 类型。
- Base URL。
- 实际模型 ID。
- API Key。
- 请求超时和重试。

API Key 保存到本地 secret store，页面不会回显完整值。模型列表是辅助选择，不保证覆盖 Provider 的全部最新模型；以 Provider 实际可用模型 ID 为准，也可以直接输入。

保存后先执行连接测试。状态应显示 LiteLLM 正常，而不是 `legacy_openai_compatible` fallback。Kali 完整安装 `requirements.txt` 后 LiteLLM 会作为统一后端启用。

### 3.2 默认模型与角色模型

默认模型供所有角色继承。只有确有需要时才覆盖角色：

| 角色 | 建议关注点 |
| --- | --- |
| Supervisor | 长上下文、规划和稳定 Tool calling |
| Web Asset Intelligence | 信息整理、Web 技术理解和工具选择 |
| Host Pentest | 推理、工具反馈分析和修复能力 |
| Knowledge | Query Rewrite、实体关系提取和引用 |
| Evidence Judge | 保守判定、结构化输出和反证识别 |
| Skill Distiller/Reviewer | 总结、脱敏和可复用性审核 |

角色配置与默认模型使用同一套 Provider、模型和高级参数结构。未覆盖的角色继续继承默认值。

### 3.3 子 Agent Profile 与 Agent 运行时

“设置 > 子 Agent”管理两类与模型角色不同层的配置：

- **专家 Profile**：系统内置 6 个可被 `agent_spawn(profile=...)` 引用的子 Agent 专家（子域发现、Web 攻击面探测、SQLi/XSS 通道验证、证据复核、知识深挖）。每个 Profile 映射到模型角色、worker 契约、工具集和单次工具轮次上限；可停用、调整轮次上限与工具集、或一键恢复默认。停用的 Profile 不会被模型 spawn。
- **Agent 运行时上限**：每任务领取上限、并行子 Agent 数、单段轮次与任务总轮次。这些配置对嵌入式 Agent Worker 即时生效（无需重启控制面）；外部 systemd worker 仍使用各自的 `--agent-worker-*` 参数。
- **知识库检索默认开关**：在 Knowledge 页面顶部可关闭“启用知识库检索（默认）”，关闭后新任务默认跳过 Knowledge 检索（上下文组装更快），Skills、MCP 与原生工具不受影响；单个任务仍可通过任务接口的 `enable_knowledge` 显式覆盖。
- **演示模式**：在 Scope 页面点击“演示模式（回放，无真实流量）”即可创建一个 `example.test` 的演示项目；项目会以录制模型回复 + 禁用工具执行的方式完整走一遍流程，适合演示和验收，不会触碰真实目标。

角色模型配置决定“用哪个模型思考”，子 Agent Profile 决定“专家如何组装、允许哪些工具、花多少轮次”，两者相互独立。

## 4. 设置风险模式

进入“设置 > 边界与风险”。

| 模式 | 适用场景 | 高风险动作 |
| --- | --- | --- |
| 安全模式 `safe_mode` | 初次查看、低风险发现 | 直接阻止 |
| 人工审核 `manual_review` | 推荐的授权测试默认模式 | 等待用户一次性批准 |
| 完全开放 `open_mode` | 隔离靶场、明确授权且可承受影响 | Scope 内由模型决定 |

模式不会删除模型可见的工具。它决定工具执行前的 Policy 结果。首轮端到端验证建议使用人工审核模式，便于确认 Gate、Evidence 和恢复流程。

## 5. 设置数据与 Knowledge 服务

进入“设置 > 存储与 Knowledge”。

### 5.1 数据库

Windows 初验可以使用 SQLite。Kali 产品验证推荐 PostgreSQL + pgvector。页面应准确显示以下状态之一：内存、SQLite、PostgreSQL、PostgreSQL + pgvector 或连接失败。

填写 PostgreSQL 主机、端口、数据库、用户名和密码后执行连接测试。保存数据库配置需要受控重启，不支持把正在运行的任务无提示热切换到另一数据库。

### 5.2 Embedding

推荐配置：

```text
Provider: Ollama
Model: bge-m3
Base URL: http://127.0.0.1:11434
Dimension: 1024
```

执行 Ollama 探测和样例 embedding。保存并重启后，对已有文档执行重新索引；只保存模型配置不会自动为旧文档补齐向量。

### 5.3 Cross-encoder 重排

Kali Knowledge Stack 默认运行 Hugging Face TEI，并加载 `BAAI/bge-reranker-v2-m3`：

```text
Provider: TEI
Model: BAAI/bge-reranker-v2-m3
Base URL: http://127.0.0.1:8081
API Path: /rerank
```

重排只处理 BM25、pgvector 和图谱通道融合后的有限候选集，不重复保存向量。服务不可用时检索会回退到确定性融合排序；页面的“测试连接”应实际向 `/rerank` 发送 query/texts 请求，而不只是检查端口。

### 5.4 OpenSearch

OpenSearch 只负责 BM25 文本检索，不存向量。检查连接、索引名和 cluster health。索引是 PostgreSQL 权威 chunk 的投影，异常时通过 reindex 修复，不手工修改单条索引文档。

### 5.5 Neo4j

配置 Bolt URI、数据库、用户名和密码，执行连接测试。Neo4j 保存审核通过的知识图谱投影；实体关系候选仍需在 Knowledge 页面确认。

### 5.6 对象存储

单机默认使用 `knowledge/objects`。原始文件保留为内容源，PostgreSQL 保存 URI、hash、版本和生命周期。需要远端对象存储时再配置 S3-compatible endpoint 和 bucket。

## 6. 检查工具

进入“设置 > 工具”。页面按能力层显示：

- 内置 Agent 工具。
- 原生 Tool Registry 适配器。
- Kali 二进制可用性。
- Metasploit RPC。
- 外部 MCP 工具。

“已安装二进制数量”和“可调用 adapter 数量”不是同一个指标。二进制存在但没有经过审核的 adapter 时，不会自动成为结构化 Tool。缺少计划中会用到的工具时，按 Kali 指南安装并重新探测。

### 6.1 分析调试工具链（可选）：接入 Burp Pro

Burp 系列工具通过 Burp Suite Professional 的 REST API 工作。社区版没有 REST API，因此系统按“服务就绪、接入即用”设计：未配置 Pro 时工具状态显示未就绪但不影响其他能力；购买/激活 Pro 后，在 Burp 中启用 REST API（Settings → Suite → REST API），把 API key 写入 `NETSEC_BURP_API_KEY`，并在 `configs/runtime.defaults.yaml` 的 `integrations.burp` 置 `enabled: true`，无需改代码即可启用主动扫描与 issue 拉取。

如果暂时没有 Pro，验证客户端行为（XSS/重定向/登录流）可以使用系统内置的 `browser_verify`（Playwright 无头浏览器），代理转发验证使用 `proxy_request`，webshell/命令通道回显验证使用 `webshell_probe`。


系统内置了面向 Burp Suite Professional REST API 的工具组（`burp_status`、`burp_active_scan`、`burp_scan_status`、`burp_findings`），让 Agent 可以检查目标 Web 行为、对已授权 URL 发起主动扫描、轮询进度并拉取 issues，用于假设生成与 Stage 2 验证。该能力组可选：没有 Burp Pro 的部署完全不受影响，Agent 会把这些工具当作“未配置的依赖”处理，不阻塞主流程。

接入步骤：

1. 在 Burp Suite Professional 中打开 Settings → Suite → REST API，启用 REST API 并复制生成的 API key。
2. 把 API key 写入 Kali 的 `runtime/secrets/model-provider.env`（或系统环境变量）的 `NETSEC_BURP_API_KEY`，避免明文写入配置文件。
3. 编辑 `configs/runtime.defaults.yaml` 的 `integrations.burp`：`enabled: true`，确认 `base_url` 与 Burp 一致（默认 `http://127.0.0.1:1337`）。
4. 重启控制面，在“设置 > 工具”中确认四个 `burp_*` 工具已进入目录。

使用注意事项：

- `burp_status`、`burp_scan_status`、`burp_findings` 是只读操作，safe_mode 即可使用；`burp_active_scan` 是真实动作，受 manual_review 门禁与 Scope 校验约束，且 dry-run 只预览不会发送流量。
- Agent 对已授权 URL 发起扫描后，通过 `burp_scan_status` 轮询、用 `burp_findings` 拉取 issues。Burp 返回的 issues 属于候选/分析输入，绑定到已批准目标并经证据校准后才可作为报告证据。
- 如果 Burp 未启用或不可达，工具会返回清晰的“Burp 不可用”依赖错误和修复提示，Agent 会把它作为修复项而不是重复重试。

## 7. 配置 MCP

进入“设置 > MCP”。Kali 默认准备 GitHub Security、CVE 和 OSINT 三个 Connector。

每个 MCP 服务器的正确流程是：

1. 新建并保存服务器的 stdio 命令或 HTTP 地址。
2. 执行 probe；系统只调用 `initialize` 和 `tools/list`，不会在探测阶段执行工具。
3. 查看服务器发布的完整只读工具目录和输入/输出 Schema。
4. 审核服务器来源、启动命令或地址以及其发布的完整工具目录。
5. 批准并启用整个服务器。

MCP 服务器是唯一审批边界，不逐个审核工具，也不为 MCP 工具设置单独的角色或阶段白名单。服务器批准并启用后，其当前工具和后续 probe 新发现的工具一起进入 Agent 工具目录；停用或撤销服务器批准会整体移除。Scope 和三种全局风险模式仍在实际调用时生效。

MCP 返回的公开漏洞或 OSINT 信息属于 Knowledge，不是目标现场 Evidence。

## 8. 维护 Knowledge

进入“Knowledge”。

### 8.1 添加内容

支持拖拽或选择 PDF、Word、Markdown、HTML 和文本文件，也可以输入 URL 抓取网页。上传后系统会保存原始对象、提取文本、清理编码和页面噪声、切分 chunk，并创建索引任务。

文档列表应显示：

- 来源和文件名。
- 当前版本和 hash。
- 解析状态。
- chunk 数量。
- Embedding、BM25 和图谱投影状态。
- 启用、停用、更新、回滚和重新索引操作。

### 8.2 更新与回滚

上传同一来源的新内容会创建新版本。旧版本进入 superseded 状态，不应继续出现在 active 检索结果中。回滚会重新激活选定版本，并重建必要投影。

### 8.3 搜索测试

在检索测试中输入问题，检查：

- BM25 和 vector 通道是否都命中。
- citation 是否包含文档、版本、chunk 和 hash。
- 是否按需返回相邻 chunk 或父 section。
- 图谱可用时是否有有界关系扩展。
- 结果是否标记 `source=knowledge`、`evidence_eligible=false`。

### 8.4 图谱候选

Knowledge 角色可以从文档生成实体和关系候选。打开候选审核，确认实体标准化、关系方向、来源 chunk、模型和 ontology version。批准后投影到 Neo4j；拒绝时填写原因。

## 9. 管理 Skills

进入“Skills”。系统只显示两类：技能插件和测试经验。

### 9.1 技能插件

普通插件目录结构：

```text
skills/<name>/SKILL.md
skills/<name>/references/...
skills/<name>/scripts/...
```

把符合规范的包放入 `skills/` 后刷新页面即可发现，无需维护根索引。大型集合可以携带 `.netsec-skill-index.json`，系统先搜索元数据，再懒加载单个正文。

启用的插件会把 name、description、tag 等轻量信息暴露给 Agent。Agent 通过 `skill_search` 找到候选，通过 `skill_load` 读取一个正文，用完可以卸载。禁用后不进入自动目录。

### 9.2 测试经验

成功任务可以自动生成 Experience Skill 草稿。草稿在 Skills 页面审核，不要求回到原会话。审核时检查：

- 是否去除真实目标、客户数据和凭据。
- 是否引用了足够 Evidence。
- 适用条件、失败条件和工具前提是否清楚。
- 是否只沉淀方法，不复制旧任务结果。

批准后发布。Experience Skill 不默认进入 Agent 自动搜索；在新任务开始前由用户显式选择。

### 9.3 为新任务选择 Skill

在新会话 Composer 中打开 Skill 选择器，或从 Skills 页面选择后返回新任务。必须在 Mission 开始前完成选择。被选 Skill 作为 forced context 提供给模型；模型可以决定如何应用，但不能把旧证据当作新目标证据。

## 10. 新建会话与任务

点击左侧“新建会话”。会话是交互分支，任务中心中的 Mission 是实际执行对象，两者不同。

在底部输入框描述：

- 授权目标。
- 希望完成的测试目标。
- 明确排除项。
- 可接受影响或时间限制。

发送前检查模型、风险模式、Knowledge、forced Skills 和 MCP 状态。发送箭头在运行中会变为中断按钮，不需要单独的“发送”和“停止”按钮。

Agent 首先返回目标理解和计划，然后生成 Scope 确认。确认前仔细检查目标、阶段、资产上限、主动动作和风险模式。

## 11. Agent Cockpit

### 11.1 中间时间线

时间线按发生顺序显示：

1. 用户消息。
2. Agent 计划或阶段决策。
3. 子 Agent/角色切换。
4. Tool call 和参数摘要。
5. Tool Observation 和 artifact 引用。
6. Evidence Judge 反馈。
7. Reflection 和 repair action。
8. Human Gate。
9. 报告或 Skill 产出。

长命令输出默认折叠。展开摘要或使用资源读取查看细节，不应让原始输出占满对话。

### 11.2 右侧状态栏

右侧只跟踪当前任务：当前阶段、当前 Agent、正在运行的工具、待确认项、Evidence 数量、Knowledge/Skill 状态和下一步。内部 Graph ID、event payload 和 worker 调试信息位于高级详情。

### 11.3 人工确认

待确认 Gate 同时出现在时间线和右侧状态栏。Gate 必须说明：

- 将执行什么。
- 对哪个目标执行。
- 风险和可能影响。
- 使用的工具和参数摘要。
- 预期获得什么证据。
- 批准后进入哪一步。

选择批准、修改或拒绝。批准只生效一次。

## 12. Stage 1 资产攻击面识别流程

在“资产与 Web 攻击面”页面，系统按以下层次呈现测绘结果：

- **覆盖状态**：每个已批准资产标记 `存活 / WAF 拦截 / 无响应 / 未覆盖 / 探测中`，顶部状态条显示汇总；新发现的子域会自动补测，无需手动逐个探测。
- **关注度与批量操作**：列表可按关注度/状态筛选、表头全选当前筛选结果，顶部“已选 N + 批量操作”统一执行批准/拒绝/探测/Host 交接。
- **关联分析**：同 IP、同技术栈、WAF 前置、暴露面（login/api/admin/upload）四类关联簇，以及“候选攻击路径（资产 → 通道 → 验证工具/门禁）”。
- **验证计划**：每个候选发现带明确的 Stage 2 验证序列（工具 + 门禁 + 命令模板），不只是一个“疑似漏洞”标签。
- **攻击路径分析（LLM）**：correlator worker 输出的攻击链假设卡片（链路、依据、优先级、置信度、验证序列）。
- **图谱探查（Neo4j）**：选中资产后按 1..N 跳扩展，展示资产 → 服务 → 发现 → 路径 → 知识实体的跨域路径（需启用 `knowledge.graph.provider=neo4j`）。

任务确认后，Agent Worker 推进资产发现和 Web Surface：

1. 被动发现与归属：Agent 先做子域/资产被动发现（subfinder/amass），再分析 DNS、证书、ASN 归属和 CDN/WAF/第三方边界，输出候选资产与归属结论。
2. 资产确认：默认部署按 intake 已确认的 Scope 自动批准范围内候选、拒绝范围外候选，任务直接进入 Web 评估；只有关闭自动批准（`auto_approve_candidates=false`）时才出现逐个人工审核门禁。需要人工介入时，在资产页检查域名、IP、服务、URL 和来源，批量批准 in-scope 资产、拒绝授权范围外的候选。
3. Web/API 攻击面评估：对已批准资产，Agent 按完整清单评估——HTTP/TLS 服务识别、技术栈与 WAF/CDN、内容与目录发现（含备份/源码文件、管理/登录入口、API 端点与规范）、安全头与 CORS/TLS、错误行为，以及 SQLi、XSS、命令注入、SSTI、路径遍历、XXE、SSRF、开放重定向、文件上传等注入通道假设。每个候选通道记录精确 URL、参数和方法，全部是观测级假设，不会在 Stage 1 投递载荷。
4. 覆盖记录：评估的每个清单项都会在 Web 评估中标记为已观测/未发现/不适用/被阻塞，你可以直接看到哪些面测过、哪些没测，而不是只有一段笼统结论。探测失败或无响应的资产同样记为“已评估（无响应）”，不会长期显示为“未评估”；只有尚未探测过的资产才属于“未覆盖”。
5. 查看结果：对话中的“Agent 结论”卡片直接显示本轮结果（资产发现/归属结论/候选发现/证据裁判数量）和关键标签；资产页、Web 评估面板和候选发现列表会同步更新。

任务事件按代推进：先看到 `passive_recon`/`dns_ownership` 子任务创建并运行，等发现代完成后才看到 Web 评估子任务；覆盖与安全验证代完成后才出现 Stage 1 证据摘要和“选择 Host 深测目标”门禁。新任务不会一创建就跳到摘要或 Host 选择，攻击路径增强（`attack_correlator`）在摘要出现后异步补充，不阻塞交接。

资产页中的候选不是漏洞结论。banner、技术版本和 Knowledge CVE 匹配只能帮助形成假设；候选通道会交接给 Stage 2，由 sqlmap、nuclei 或 Burp 在对应风险模式下验证。

## 13. 创建 Host Handoff

选择建议深测目标（或自行勾选）后生成 Host Mission。若目标属于同一条攻击路径，系统会自动组成**跨目标攻击链**：

- 每一步按顺序执行，前一步未完成不会启动下一步；
- 后一步自动继承前序证据，并接收前序步骤发布的链产物（凭据引用、会话、代理端点、webshell URL、token——只传引用不传明文）；
- 前一步成功后自动推进下一步；也可通过 `attack-chains/:advance` 手动推进，`attack-chains/:publish-artifact` 手动发布产物。

任务中心可看到每个链步骤的 run 与状态；高风险验证动作（爆破、webshell、代理转发、浏览器验证、sqlmap/nuclei/Burp）均在人工门禁确认后执行。

在资产页选择一个已批准资产或服务，打开 Handoff 预览。确认：

- 目标和端口。
- 来源和 Scope。
- Web Surface 和服务观察。
- 候选漏洞与未确认项。
- Knowledge citation、Skill refs 和 Evidence refs。
- 风险模式和 Host 配额。

创建 Handoff 后系统生成新的 Host Mission 和独立 Conversation。Host Start Gate 会明确说明批准后将创建/启动哪个 Host Run。多选资产应分别创建隔离的 Host Mission。

## 14. Host L1-L5

进入 Host 页面或对应 Conversation，按阶段查看：

| 阶段 | 用户检查内容 |
| --- | --- |
| L1 | 工具目标是否正确，端口和服务是否由新 observation 支持 |
| L2 | 漏洞假设是否绑定事实、Knowledge citation 和验证计划 |
| L3 | 是否为低影响验证，失败是否保留而非包装成成功 |
| PoC | 工具/模块/脚本选择和证据标准是否合理 |
| Command Primitive | 是否有目标侧回读、会话或回调证据 |
| L4 | 是否证明稳定控制和 before/after 反馈 |
| L5 | 是否在 Scope 与风险模式允许范围内证明有界影响 |
| Judge | 是否正确降级 attempted、banner-only、stale 或 unbound 结果 |
| Reflection | 是否给出有限、可解释的修复路径 |

人工审核模式下，高风险动作必须出现 Gate。如果页面刷新后 Gate 消失、批准没有反馈或工具没有继续执行，应停止任务并按故障章节检查。

## 15. 任务中心与会话管理

任务中心列出用户 Mission，而不是所有内部节点。状态包括规划中、运行中、等待确认、暂停、完成和失败。

- 点击 Mission 返回对应 Agent Conversation。
- Pause 停止领取新节点。
- Continue 从当前图状态继续。
- Fork 从持久 Checkpoint 创建并存会话分支。
- 完成且有报告的 Mission 可以直接跳转报告。

左侧会话列表管理主 Conversation 和 Fork。删除会话前确认是否仍关联需要保留的 Mission、报告或 Evidence；产品数据删除应遵循 Web 的确认提示。

## 16. Checkpoint、Resume 与 Fork

### 16.1 Resume

在 Host 或任务恢复界面选择 Checkpoint，先查看恢复预览和目标节点，再通过 Resume Gate 执行。恢复同一 Mission 时不应重复已完成工具调用或重新消费旧 Gate。

### 16.2 Fork

从 Checkpoint 选择 Fork 后：

1. 左侧应同时出现原会话和新分支。
2. 新分支显示来源 Checkpoint。
3. 在新分支输入替代策略或调整配置。
4. 原分支消息、工具、报告和状态保持不变。

Fork 用于比较不同路径。要在全新目标复用方法，应使用 Skill，不应 Fork 旧目标任务。

## 17. 报告

报告页按 Mission 管理版本：

| 状态 | 含义 |
| --- | --- |
| 实时摘要 | 随执行更新的过程视图，不是正式报告 |
| 草稿 | 可补充、修订和准备审核 |
| 审核中 | 已提交审核，等待最终确认 |
| 最终报告 | 当前正式版本 |
| 已替代 | 被新最终版本替代，仍保留审计 |

阅读版默认显示 Scope、资产发现路径、Web Surface、Host attack chain、Evidence 等级、修复建议和引用。JSON、hash、event id 和 artifact URI 放在高级详情。

所有高等级结论都应能跳转到 observation/evidence。Knowledge citation 只能作为背景资料。

## 18. 通道级测试状态与 Canary 验证

Stage 2 测试期间，系统为每个攻击通道（URL、findings、Host 服务）自动维护
一份持久状态：已经尝试过什么工具、失败原因（例如被 WAF 挑战、登录墙、
超时）、已有证据、当前结论和系统建议的下一步。你在会话中看到的“下一步
建议”与深测进度都来自这份状态，而不是模型临时记忆，因此暂停、失败重试
或分支后系统能准确恢复。

验证结论遵循“双通道 Canary”规则：Agent 会向授权目标嵌入一个唯一的
测试锚点值，只有该值在至少两个独立位置（响应内容、错误页、存储数据、
日志）或通过外部回调通道出现，对应漏洞才会被标记为“确认”；仅一处出现
只算强候选，不会直接进入报告。这是系统防止误报的核心机制，也意味着你
看到的确认结果都有可复核的锚点证据。

## 19. 一条推荐的首轮路径

```text
设置 LiteLLM Provider/API Key
  -> 检查 PostgreSQL/pgvector/OpenSearch/Neo4j/Ollama
  -> 探测并审核 MCP
  -> 导入 Knowledge 并检查 hybrid retrieval
  -> 检查 Skills
  -> 新建 Conversation
  -> 输入授权目标
  -> 确认 Scope 和 manual_review
  -> Stage 1 资产发现/Web Surface
  -> 批准资产（默认自动批准；关闭自动批准时逐个审核）
  -> 创建 Host Handoff
  -> 批准 Host Start Gate
  -> Host L1-L5/Evidence Judge
  -> 报告草稿/审核/最终版
  -> 审核 Experience Skill
  -> 新建任务并强制加载 Skill
  -> 验证 pause/continue/fork/checkpoint/restart
```

## 20. 常见问题

| 现象 | 检查 |
| --- | --- |
| 模型一直等待 | 默认/角色路由、API Key、Base URL、真实模型 ID和 live probe |
| LiteLLM 显示 fallback | 当前 Python 环境是否安装完整 requirements，服务是否用正确 venv 启动 |
| Knowledge 只有关键词结果 | Ollama/bge-m3 是否启用、维度是否为 1024、是否完成 reindex |
| OpenSearch 或 Neo4j 无数据 | 文档版本和 projection 状态、维护任务、连接测试和审核状态 |
| MCP 已启用但模型看不到 | 服务器是否已批准、probe 是否成功、工具目录是否非空、角色/阶段是否匹配 |
| 工具数量很少 | 区分 Kali 二进制、原生 adapter、内置工具和 MCP；重新运行工具探测 |
| Human Gate 不出现 | 当前是否为 manual_review、动作动态风险是否命中、是否查看正确 Conversation |
| 新任务直接跳到“证据摘要/选择 Host” | 升级到本轮 Stage 1 顺序修复并重启控制面；正确顺序应先出现 passive_recon/dns_ownership，再出现 Web 评估 worker，最后才是摘要 |
| Fork 没有新会话 | 是否从持久 Checkpoint fork，检查 parent/source checkpoint 和 conversation id |
| 报告只有摘要 | Mission 是否已创建草稿并进入审核生命周期 |
| Knowledge 被写成漏洞证据 | 检查来源标记，Knowledge 必须是 `evidence_eligible=false` |
| 页面语言混杂 | 刷新 i18n 资源；协议、工具和模型名可保留英文，产品文案不应混杂 |

## 21. 数据与安全

- 不把客户目标、凭据、API Key、Evidence、`runtime/` 或 `knowledge/objects/` 提交到 Git。
- 不在 Skill 中保存真实目标和旧任务证据。
- 不在未经授权的目标上使用系统。
- 首次 Kali 使用保持所有服务监听回环地址。
- 执行 `open_mode` 前确认目标隔离、快照和恢复条件。
- 定期备份 PostgreSQL、Knowledge 原始对象、Evidence、最终报告、已发布 Experience Skills 和本地配置密钥。
