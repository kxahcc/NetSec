# NetSec Agent V2 用户使用手册

# 第一部分 通用说明

### 0.1 核心对象模型与命名

系统以「项目 → 任务 → 会话」三层组织：

- **项目（Proj）**是唯一顶层容器：无论是目标与授权创建的，还是 Agent 对话创建任务时自动生成的，最终都是一个项目。项目含授权（RoE）、风险模式、Benchmark 开关、证明通道与项目报告。
- **任务（ASM / Host）**是项目下的执行单元：ASM 负责资产与 Web 攻击面识别，Host 负责目标 L1-L5 证明闭环；一个项目可有多个任务。
- **会话**是任务的交互界面（主会话 + 分支），不构成独立层级。

命名统一为「身份行 + 可选可读名」：项目显示 `Proj · 目标`，任务显示 `ASM · 目标` / `Host · 目标`，分支显示 `前缀 · 分支 N · 目标`；项目可另起可读名。eng_id/mission_id 等 ID 仅为内部标识，不作为主展示；会话/任务重命名时 ASM/Host 前缀锁定。
## 1. 使用前提

NetSec Agent V2 只用于明确授权的域名、IP、CIDR、服务、靶场或实验网络。首次完整使用应在 Kali 上完成环境部署，并使用自有测试目标验证。

系统的正式入口是 Web UI。安装、服务启动和故障诊断见 [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md)。本手册从 Web 已经可以访问开始说明日常操作。

## 2. 第一次进入系统

打开 `http://127.0.0.1:8000/app/`。远程 Kali 建议通过 SSH tunnel 访问，不要直接把未启用认证的控制面暴露到网络。

开发/单机模式默认不开启登录（`--auth-enabled` 未加），打开即进入系统；若部署者以 `--auth-enabled` 启动，未登录会先进入登录页，登录成功后再进入系统（见本章“认证模式下的首次进入”）。

首次使用按以下顺序准备：

1. 在左下角设置入口选择中文或 English。
2. 配置默认模型和 API Key，检查角色模型路由。
3. 选择风险模式。
4. 检查数据库、Embedding、TEI 重排、OpenSearch、Neo4j 和对象存储。
5. 检查 Kali 工具环境（含 ZAP、浏览器等可选能力）。
6. 探测 MCP 工具目录并审核整个 MCP 服务器。
7. 导入或上传 Knowledge，完成索引。
8. 检查 Skills 目录与学习推荐。
9. 为真实目标配置 Rules of Engagement（RoE）。
10. 新建会话并创建首个任务。

若部署者开启了认证（`--auth-enabled`），未登录会先进入登录页，登录成功后再进入系统。admin 首次引导、用户管理、密码重置等管理员操作见第三部分“系统启用与用户管理”。

## 3. Web 控制台页面总览

Web 控制台是系统的主要入口，由左侧导航进入以下工作区。标注“管理员”的页面/设置区块仅在认证模式下对 admin 角色可见。

| 页面 | 用途 | 适用身份 | 详见 |
| --- | --- | --- | --- |
| Agent（Agent Cockpit） | 新建会话、发送任务、查看时间线与右侧状态、处理人工确认 | 所有用户 | 普通用户“Agent Cockpit” |
| 任务中心 | 管理全部 Mission：暂停 / 继续 / Fork / 切换 / 跳转报告 | 所有用户 | 普通用户“任务中心与会话管理” |
| 资产与 Web 攻击面 | 审核候选资产、查看覆盖状态 / 关联簇 / 验证计划 / 攻击路径、创建 Host Handoff | 所有用户 | 普通用户“Stage 1 流程”“创建 Host Handoff” |
| Host | 查看 L1-L5、阶段质量门、Checkpoint、Host 交接摘要 | 所有用户 | 普通用户“Host L1-L5” |
| 深测看板 | 运行分析总览、Span 链路回放、探测工作台、ChannelGraph、Web 流量工具 | 所有用户 | 普通用户“深测看板”“Web 流量工具” |
| 报告 | 测试结果 / 审计详情双标签、创建草稿、审核与发布、Report Writer 自动生成、版本管理 | 所有用户 | 普通用户“报告” |
| Knowledge | 上传 / 抓取、检索、索引运行、图谱候选审核 | 管理员为主 | 管理员“维护 Knowledge” |
| Skills | 技能目录、测试经验、学习推荐与蒸馏、任务前选择 | 管理员为主，任务前选择面向所有用户 | 管理员“管理 Skills”；普通用户“为新任务选择 Skill” |
| 设置 | 模型、子 Agent、边界与风险、存储与 Knowledge、工具、MCP、治理与自动化、情报治理、用户管理、系统状态 | 管理员 | 管理员部分 |

### 3.1 通用操作习惯

- 页面语言在左下角设置中切换；产品文案使用 key-based i18n，协议、工具与模型名可保留英文。
- 大列表支持筛选、排序与分页；资产页表头全选作用于当前筛选结果，批量操作统一作用于选中集。
- 长任务在后台执行，页面以事件驱动方式自动刷新，不需要手工刷新；长时间无变化时先检查右侧状态栏的“待确认项”与任务中心状态。
- 所有人工确认（Gate）都应先阅读目标、工具、风险、预期证据与后续节点，批准只生效一次，不会自动扩展授权范围。
- 报告、证据与通道状态可以从各自页面跳转到原始 observation/evidence；无法跳转的结论不作为漏洞成立依据。

## 4. 常见问题

| 现象 | 检查 |
| --- | --- |
| 模型一直等待 | 默认/角色路由、API Key、Base URL、真实模型 ID 和 live probe |
| LiteLLM 显示 fallback | 当前 Python 环境是否安装完整 requirements，服务是否用正确 venv 启动 |
| Knowledge 只有关键词结果 | Ollama/bge-m3 是否启用、维度是否为 1024、是否完成 reindex |
| OpenSearch 或 Neo4j 无数据 | 文档版本和 projection 状态、维护任务、连接测试和审核状态 |
| MCP 已启用但模型看不到 | 服务器是否已批准、probe 是否成功、工具目录是否非空 |
| 工具数量很少 | 区分 Kali 二进制、原生 adapter、内置工具和 MCP；重新运行工具探测 |
| Human Gate 不出现 | 当前是否为 `manual_review`、动作动态风险是否命中、RoE 是否允许、是否查看正确 Conversation |
| RoE 拒绝动作 | 检查范围根、方法、破坏性上限、认证/canary/OOB 许可 |
| 通道状态不更新 | 确认工具执行已落库（replay/intruder/browser 会自动投影） |
| Canary 一直不确认 | 是否 ≥2 个独立通道命中或 OOB 回调命中、canary 是否过期/撤销 |
| 新任务直接跳到“证据摘要/选择 Host” | 正确顺序应先出现 `passive_recon`/`dns_ownership`，再出现 Web 评估 worker，最后才是摘要 |
| Fork 没有新会话 | 是否从持久 Checkpoint fork，检查 parent/source checkpoint |
| 报告只有摘要 | Mission 是否已创建草稿并进入审核生命周期；Host 终态后是否已触发 Report Writer 生成成熟双报告草稿 |
| Knowledge 被写成漏洞证据 | 检查来源标记，Knowledge 必须是 `evidence_eligible=false` |
| 页面语言混杂 | 刷新 i18n 资源；协议、工具和模型名可保留英文，产品文案不应混杂 |

## 5. 数据与安全

- 不把客户目标、凭据、API Key、Evidence、`runtime/` 或 `knowledge/objects/` 提交到 Git。
- 认证模式下每个用户的数据按属主隔离（任务/资产/运行/报告/证据），admin 可审计全局；未登录无法访问任何页面/API。
- 用户管理仅 admin 可见可用；删除用户会吊销其全部会话令牌，admin 也可单独吊销某用户的全部会话。
- 登录连续失败会触发限速（默认 10 次/15 分钟按用户名+IP），超限返回 429；认证与用户管理事件写入审计文件，admin 可通过 `GET /auth/audit` 查询。
- 不要把未启用认证的控制面绑定到非回环地址；对外部署必须加 `--auth-enabled`。
- 不在 Skill 中保存真实目标和旧任务证据。
- 不在未经授权的目标上使用系统；真实目标必须配置 RoE。
- 首次 Kali 使用保持所有服务监听回环地址。
- 执行 `open_mode` 前确认目标隔离、快照和恢复条件。
- 定期备份 PostgreSQL、Knowledge 原始对象、Evidence、最终报告、已发布 Experience Skills、运行时状态与本地配置密钥。
# 第二部分 普通用户操作

## 6. 一次任务操作全景

普通用户一次典型任务的完整路径如下；每个环节对应本部分后续章节：

```text
新建会话并描述授权目标
  -> 查看 Agent 计划并确认 Scope（任务/资产上限/风险模式）
  -> Stage 1 资产发现与 Web 攻击面（资产页查看覆盖、关联、验证计划）
  -> 确认候选资产（默认自动批准；关闭自动批准时逐个审核）
  -> 选择目标创建 Host Handoff
  -> 处理 Host Start Gate 与后续人工确认
  -> 在深测看板查看通道状态、Canary 与运行统计
  -> 报告草稿 / 审核 / 最终版
  -> 在新任务中复用 Experience Skill
```

任务推进过程中遇到需要确认的 Gate，请阅读目标、工具、风险、预期证据与后续节点后再批准；批准只生效一次。
## 7. 新建会话与任务

点击左侧“新建会话”。会话是交互分支，任务中心中的 Mission 是实际执行对象，两者不同。

在底部输入框描述：授权目标、希望完成的测试目标、明确排除项、可接受影响或时间限制。发送前检查模型、风险模式、Knowledge、forced Skills、MCP 与 RoE 状态。发送箭头在运行中会变为中断按钮。

Agent 首先返回目标理解和计划（execution_steps），然后生成 Scope 确认。确认前仔细检查目标、阶段、资产上限、主动动作和风险模式。

### 7.1 目标与授权：项目化入口

左侧导航“目标与授权”提供确定目标的一键测试入口：填写项目名称、目标（URL / 域名 / CIDR / ASN，可多行），配置风险模式（项目 ID 由系统自动生成并作为内部标识，界面无需填写），管理员还可开启 Benchmark 模式与证明通道（例如 CVE-Bench 的 upload 判定端点）。创建后系统自动归一化目标、把 URL 摄入为已批准资产并启动 Stage 1，任务统一命名为 `Proj · 目标`。

页面右侧“我的测试项目”按项目管理：显示项目名称、`Proj · 目标`、阶段、风险模式、Benchmark 标记、创建时间；可“使用此项目”切换当前项目、“打开任务中心”带项目筛选跳转、“重命名项目”或“删除项目”。目标与授权创建的项目会在任务中心、报告、资产与探测看板中统一以 `Proj · 目标` 出现，可通过任务切换器跨页面切换。

证明通道、Benchmark 模式与 RoE 授权约束对普通用户同样开放（变更进入事件审计），CTF 提交 flag、CVE-Bench 判定上传都可在自己的项目里完成。对未知目标的探索性测试仍建议走 Agent 对话；目标与授权适合确定目标、Benchmark、CTF 等“从授权信息直接跑到底”的场景。创建后系统自动派生 ASM/Host 任务并归入该项目。
## 8. Agent Cockpit

### 8.1 中间时间线

时间线按发生顺序显示：用户消息、Agent 计划或阶段决策、子 Agent/角色切换、Tool call 和参数摘要、Tool Observation 和 artifact 引用、Evidence Judge 反馈与独立复核结果、Reflection 和 repair action、Human Gate、通道状态更新、报告或 Skill 产出。长命令输出默认折叠，使用资源读取查看细节。

### 8.2 右侧状态栏

右侧只跟踪当前任务：当前阶段、当前 Agent、正在运行的工具、待确认项、Evidence 数量、通道状态摘要（尝试次数、主导失败模式、难度）、Knowledge/Skill 状态和下一步。内部 Graph ID、event payload 和 worker 调试信息位于高级详情。

### 8.3 人工确认

待确认 Gate 同时出现在时间线和右侧状态栏。Gate 必须说明将执行什么、对哪个目标执行、风险和可能影响、使用的工具和参数摘要、预期获得什么证据、批准后进入哪一步。选择批准、修改或拒绝，批准只生效一次。

## 9. Stage 1 资产攻击面识别流程

在“资产与 Web 攻击面”页面，系统按以下层次呈现测绘结果：

- **覆盖状态**：每个已批准资产标记 `存活 / WAF 拦截 / 无响应 / 未覆盖 / 探测中 / 已评估`，顶部状态条显示汇总。
- **关注度与批量操作**：列表可按关注度/状态筛选、表头全选当前筛选结果，顶部“已选 N + 批量操作”统一执行批准/拒绝/探测/Host 交接。
- **关联分析**：同 IP、同技术栈、WAF 前置、暴露面（login/api/admin/upload）四类关联簇，以及候选攻击路径（资产 → 通道 → 验证工具/门禁）。
- **验证计划**：每个候选发现带明确的 Stage 2 验证序列（工具 + 门禁 + 命令模板）。
- **攻击路径分析（LLM）**：correlator worker 输出的攻击链假设卡片（链路、依据、优先级、置信度、验证序列）。
- **图谱探查（Neo4j）**：选中资产后按 1..N 跳扩展，展示资产 → 服务 → 发现 → 路径 → 知识实体的跨域路径。

任务事件按代推进：先看到 `passive_recon`/`dns_ownership` 子任务创建并运行，等发现代完成后才看到 Web 评估子任务；覆盖与安全验证代完成后才出现 Stage 1 证据摘要和“选择 Host 深测目标”门禁。新任务不会一创建就跳到摘要或 Host 选择；攻击路径增强在摘要出现后异步补充，不阻塞交接。

资产页中的候选不是漏洞结论。banner、技术版本和 CVE 匹配只能帮助形成假设；候选通道会交接给 Stage 2，由 sqlmap、nuclei、Burp、Intruder 或 PoC 契约在对应风险模式下验证。

## 10. 通道状态与 Canary 验证

Stage 2 测试期间，系统为每个攻击通道（URL、findings、Host 服务）自动维护持久状态：尝试过什么工具、失败原因（WAF 挑战/登录墙/超时等）、已有证据、当前结论、难度与下一步建议。你可以在资产页的“通道状态”面板查看：通道列表、尝试次数、主导失败模式、相关性分组（同 host/WAF 共享 blocker）、难度信号与推荐动作。暂停、失败重试或分支后系统能准确恢复。

验证结论遵循双通道 Canary 规则：Agent 会向授权目标嵌入唯一测试锚点值，只有该值在至少两个独立位置（响应内容、错误页、存储数据、日志）或通过外部回调通道出现，对应漏洞才会被标记为“确认”；仅一处出现只算强候选，不会直接进入报告。Canary 生命周期（生成/观察/确认/过期/撤销）在通道状态面板可查。

## 11. Web 流量工具（Repeater / Intruder）

在“深测看板 > Web 流量”中，你可以看到系统自动记录的语义化流量 journal：每次 curl/httpx/nuclei/ffuf/browser/replay/intruder 请求的 URL、方法、状态、响应摘要、参数/Cookie/WAF 标记与插入点。

Agent 在会话中使用 `http_replay` 对已捕获请求进行编辑重放，使用 `http_intruder` 对插入点（query/form/json/header/body/path）跑 payload 集，并按状态码、长度、正则、时间窗与布尔差分判据给出命中/未命中。所有重放与模糊测试结果自动进入通道状态与证据轨迹。

## 12. 创建 Host Handoff

选择建议深测目标（或自行勾选）后生成 Host Mission。若目标属于同一条攻击路径，系统会自动组成跨目标攻击链：每一步按顺序执行，前一步未完成不会启动下一步；后一步自动继承前序证据并接收前序步骤发布的链产物（凭据引用、会话、代理端点、webshell URL——只传引用不传明文）；前一步成功后自动推进下一步，也可手动推进；失败步骤可回滚到上一步修复后重试。

在资产页选择一个已批准资产或服务，打开 Handoff 预览，确认目标和端口、来源和 Scope、Web Surface 和服务观察、候选漏洞与未确认项、Knowledge citation/Skill refs/Evidence refs、风险模式和 Host 配额。创建 Handoff 后系统生成新的 Host Mission 和独立 Conversation；Host Start Gate 会明确说明批准后将创建/启动哪个 Host Run。多选资产应分别创建隔离的 Host Mission。

## 13. Host L1-L5 与阶段质量门

进入 Host 页面或对应 Conversation，按阶段查看：

| 阶段 | 用户检查内容 |
| --- | --- |
| L1'/L2'/L3' | Web 通道工作单是否覆盖全部交接通道、存在性证据、越权/注入验证 |
| L1 | 工具目标是否正确，端口和服务是否由新 observation 支持 |
| L2 | 漏洞假设是否绑定事实、Knowledge citation 和验证计划 |
| L3 | 是否为低影响验证，失败是否保留而非包装成成功 |
| PoC | 工具/模块/脚本选择和 PoC 契约判据是否合理 |
| Command Primitive | 是否有目标侧回读、会话或回调证据 |
| L4 | 是否证明稳定控制和 before/after 反馈 |
| L5 | 是否在 Scope 与风险模式允许范围内证明有界影响 |
| Judge | 是否正确降级 attempted、banner-only、stale 或 unbound 结果 |
| Reflection | 是否给出有限、可解释的修复路径 |

每个阶段都有质量门：进入下一阶段前必须满足显式证据/覆盖率判据，不满足时任务停留在本阶段并给出 blocker 说明。人工审核模式下，高风险动作必须出现 Gate。如果页面刷新后 Gate 消失、批准没有反馈或工具没有继续执行，应停止任务并按故障章节检查。

## 14. 深测看板（ChannelGraph）

“深测看板”把通道状态、攻击链与 Agent 位置画成一张图：每个通道节点显示状态、难度、主导失败模式与证据数；攻击链节点显示步骤、当前步与状态；Agent 节点显示谁正在测什么。你可以对单个通道下发结构化转向指令（换工具、暂停、升级为 PoC、调整并行），指令按语义执行并写入审计。看板同时展示共享 blocker 汇总、优先级通道排序与运行统计（阶段漏斗、按来源工具使用、难度分布）。看板顶部提供“运行分析总览”：模型调用、总 Token、成本、工具调用与失败等 KPI，以及可切换指标、可筛选模型的图表；Span 链路回放面板展示 run / execution / turn / tool 四层；探测工作台按“模板 → 重放 → 差分证据 → PoC 验证”使用，需在 Stage 2 任务下操作。

## 15. 任务中心与会话管理

任务中心列出用户 Mission，状态包括规划中、运行中、等待确认、暂停、完成和失败。点击 Mission 返回对应 Agent Conversation；Pause 停止领取新节点；Continue 从当前图状态继续；Fork 从持久 Checkpoint 创建并存会话分支；完成且有报告的 Mission 可以直接跳转报告。左侧会话列表管理主 Conversation 和 Fork；删除会话前确认是否仍关联需要保留的 Mission、报告或 Evidence。


任务中心同时按“项目”组织：目标与授权创建的项目会以 `Proj · 目标` 卡片列出（阶段、风险、Benchmark、创建时间、关联任务数），支持“使用此项目 / 打开项目 / 查看报告 / 重命名 / 删除”；项目筛选下拉可只看某个项目的任务。Agent 会话任务显示 `ASM · 目标`（Stage 1）或 `Host · 目标`（Stage 2）前缀；重命名会话时前缀锁定，只能修改后半部分名称。任务中心采用两栏：左栏项目列表（聚合状态、子任务数），右栏项目详情与该项目下的 ASM/Host 任务；任务动作统一为「会话 / 结果 / 报告视图 / 重命名 / 删除」。类型筛选包含 ASM / Host / Proj 三类：选择 Proj 时只显示项目，选择 ASM/Host 时只显示对应 Agent 任务。
## 16. Checkpoint、Resume 与 Fork

在 Host 或任务恢复界面选择 Checkpoint，先查看恢复预览和目标节点，再通过 Resume Gate 执行。恢复同一 Mission 时不应重复已完成工具调用或重新消费旧 Gate。

Fork 后左侧应同时出现原会话和新分支，新分支显示来源 Checkpoint；在新分支输入替代策略或调整配置，原分支消息、工具、报告和状态保持不变。Fork 用于比较不同路径；要在全新目标复用方法，应使用 Skill，不应 Fork 旧目标任务。

## 17. 报告

报告页按「测试报告 / 审计详情」两个标签页管理：实时摘要（随执行更新的过程视图）、草稿、审核中、最终报告、已替代（被新最终版本替代，仍保留审计）。测试结果报告与过程审计报告是独立的文档族（`results` / `audit`），各自有独立的创建草稿、提交审核与定稿生命周期，互不串扰。点击“创建草稿”把当前实时摘要固化为确定性草稿；Host 终态后系统会自动执行 **Report Writer（报告生成 Agent）**，基于证据 Dossier 与报告 schema 用 LLM 生成成熟的测试结果报告与过程审计报告草稿，人工审核后定稿。阅读版默认显示 Scope、资产发现路径、Web Surface、逐条漏洞（风险/CWE/影响/PoC/复现/测试方式/证据/修复）、Evidence 等级、修复建议和引用；所有高等级结论都应能跳转到 observation/evidence；Knowledge citation 只能作为背景资料。


报告页默认跟随当前任务或项目，也可用右上任务切换器切换其他任务与 `Proj · 目标` 项目。**测试报告**标签页展示测试结果：执行摘要、授权范围、资产与攻击面、逐条漏洞发现（风险/CWE/影响/PoC/复现步骤/测试方式/证据引用/修复建议）、证明与判定反馈（Benchmark/CTF）、修复建议汇总；**审计详情**标签页展示执行过程：过程概述、阶段时间线、模型调用/Token/缓存/耗时、工具调用统计、证据浏览器与审计事件流。系统开发类内容不会进入测试报告。报告分三级：ASM 任务报告、Host 任务报告、项目汇总报告；每一级都拆「测试结果报告」与「过程审计报告」两形态。测试结果报告把已验证漏洞与候选观察分组呈现（“已确认漏洞”按风险从高到低在前，“候选发现与观察”按端点/议题去重合并），避免把假设与结论混排；审计报告按关键时间线列出阶段里程碑。阶段完成时系统先固化确定性草稿，Host 终态后 Report Writer 自动为项目及其 ASM/Host 子任务生成各自的成熟双报告草稿，人工审核后定稿；final 报告冻结快照不再随测试变化。Benchmark / CTF 的提交反馈在“证明与判定”小节体现，无判定通道的普通测试该小节留空。测试结果报告还会给出按严重级统计的发现数量，并包含“测试方法与限制”小节（黑盒方法、工具、OOB 通道、配额与未验证假设）。

审计详情页的证据浏览器支持按阶段/类型筛选、关键词搜索、分页和“查看内容”（读取对应 artifact 原文）；审计事件流支持按事件类型筛选、分页、可读摘要与“查看详情”（展开原始事件载荷）。若任务尚未生成成熟报告，报告正文会显示占位提示，可在“审核与发布”点击“生成成熟报告”让 Report Writer 基于最新证据重新生成项目及 ASM/Host 任务的双报告（耗时较长）。
## 18. 为新任务选择 Skill

在新会话 Composer 中打开 Skill 选择器，或从 Skills 页面选择后返回新任务。必须在 Mission 开始前完成选择。被选 Skill 作为 forced context 提供给模型；模型可以决定如何应用，但不能把旧证据当作新目标证据。技能目录按索引提供全量元数据并支持搜索过滤；任务进行中，Agent 仍可自行通过 `skill_search` 检索未直接加载的技能，目录之外的技能依赖该检索通道发现。

# 第三部分 管理员与运营者操作

## 19. 管理员配置地图

管理员配置集中在“设置”页，按层次管理：

| 区块 | 内容 | 本章 |
| --- | --- | --- |
| 模型 | Provider、默认模型与角色模型、高级参数；API Key 加密保存，不完整回显；模型选项与计价目录同步 | 设置模型 |
| 子 Agent | 专家 Profile 与 Agent 运行时上限（并行子 Agent、轮次预算） | 设置模型 |
| 边界与风险 | 风险模式（safe_mode / manual_review / open_mode）与 Rules of Engagement | 设置风险模式与授权边界 |
| 存储与 Knowledge | 数据库、Embedding、Cross-encoder 重排、OpenSearch、Neo4j、对象存储 | 设置数据与 Knowledge 服务 |
| 工具 | 内置工具、原生适配器、Kali 二进制、Metasploit RPC、ZAP / 浏览器等可选能力 | 检查工具 |
| MCP | 服务器配置、只读探测、目录审核、批准启用 | 配置 MCP |
| 治理与自动化 | Hooks、定时任务、通知规则与 Outbox、密钥轮换、数据保留、配置审计与回滚、本地模型发现 | 治理与自动化 |
| 情报治理 | CVE 学习候选与 Payload 学习候选审核、批准 / 拒绝 | 情报治理 |
| 用户管理 | 创建 / 编辑 / 启停 / 重置密码 / 删除用户、角色分配、账户统计（认证模式） | 系统启用与用户管理 |
| 系统状态 | 数据栈连接状态、模型路由状态、上下文组装性能基准 | 部署指南 |

## 20. 系统启用与用户管理

认证模式（`--auth-enabled`）下：

1. 打开系统地址，未登录显示登录页，使用 admin 账户登录。
2. Web 控制台管理员（`admin`）只在首次启动（用户表为空）时引导：部署者可设置 `NETSEC_ADMIN_PASSWORD`；本地开发以 `--dev-default-admin-password` 启动得到 `admin`/`admin123`；生产未设置环境变量时生成强随机密码并在控制台打印一次。注意该账户是平台自身的管理员，与被测目标的默认凭据（例如 DVWA 的 `admin`/`password`）是两个独立概念。
3. 已有 admin 的密码不会被重启、环境变量或开发默认值隐式重置；忘记密码时由部署者在回环环境执行 `python -m netsec_control_plane --reset-admin-password <新密码>` 显式重置。
4. admin 在“设置 > 用户管理”创建其他用户（用户名、初始密码、角色、邮箱），可编辑、启停、重置密码或删除；删除用户会吊销其全部会话令牌。
5. 若部署开启 `--allow-self-registration`，登录页出现“注册”入口，访客可自助创建账号。
6. 普通用户只能看到自己的任务与数据；admin 可查看全局；viewer 角色只读。
7. 右上角用户菜单显示当前账户与角色，可进入“用户管理”（仅 admin）或“登出”。

认证、限速与审计细节见 [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md) 及白皮书第 23 章。
## 21. 设置模型

进入“设置 > 模型”。
### 21.1 Provider

选择 Provider 后填写：Provider 类型或 OpenAI-compatible 类型、Base URL、实际模型 ID、API Key、请求超时和重试。API Key 保存到本地 secret store，页面不会回显完整值。模型列表是辅助选择，以 Provider 实际可用模型 ID 为准，也可以直接输入。

保存后先执行连接测试。Kali 完整安装 `requirements.txt` 后 LiteLLM 会作为统一后端启用，状态应显示 LiteLLM 正常而不是 fallback。

### 21.2 默认模型与角色模型

默认模型供所有角色继承。只有确有需要时才覆盖角色：Supervisor（长上下文、规划和稳定 Tool calling）、Web Asset Intelligence（信息整理、Web 技术理解和工具选择）、Host Pentest（推理、工具反馈分析和修复能力）、Knowledge（Query Rewrite、实体关系提取和引用）、Evidence Judge（保守判定、结构化输出和反证识别）、Skill Distiller/Reviewer（总结、脱敏和可复用性审核）、Report Writer（报告撰写与证据组织，建议用较强模型）。

角色配置与默认模型使用同一套 Provider、模型和高级参数结构。未覆盖的角色继续继承默认值。

### 21.3 子 Agent Profile 与 Agent 运行时

“设置 > 子 Agent”管理两类与模型角色不同层的配置：

- **专家 Profile**：系统内置可被 `agent_spawn(profile=...)` 引用的子 Agent 专家（子域发现、Web 攻击面探测、SQLi/XSS 通道验证、访问控制验证、访问策略研究、证据复核、知识深挖）。每个 Profile 映射到模型角色、worker 契约、工具集、单次工具轮次上限、独立预算（单次/总轮次、Token、墙钟、工具墙钟、TTL）与完成契约（`result_schema`）；表格中“预算 / 完成契约”列展示这些上限，可停用、调整轮次上限与工具集、或一键恢复默认。
- **Agent 运行时上限**：每任务领取上限、并行子 Agent 数、单段轮次与任务总轮次。这些配置对嵌入式 Agent Worker 即时生效（无需重启控制面）。
- **知识库检索默认开关**：在 Knowledge 页面顶部可关闭“启用知识库检索（默认）”，关闭后新任务默认跳过 Knowledge 检索，Skills、MCP 与原生工具不受影响。
- **演示模式**：在 Scope 页面点击“演示模式（回放，无真实流量）”即可创建 `example.test` 演示项目，以录制模型回复 + 禁用工具执行的方式完整走一遍流程。

角色模型配置决定“用哪个模型思考”，子 Agent Profile 决定“专家如何组装、允许哪些工具、花多少轮次”，两者相互独立。

## 22. 设置风险模式与授权边界

进入“设置 > 边界与风险”。

| 模式 | 适用场景 | 高风险动作 |
| --- | --- | --- |
| 安全模式 `safe_mode` | 初次查看、低风险发现 | 直接阻止 |
| 人工审核 `manual_review` | 推荐的授权测试默认模式 | 等待用户一次性批准 |
| 完全开放 `open_mode` | 隔离靶场、明确授权且可承受影响 | Scope 内由模型决定 |

模式不会删除模型可见的工具。它决定工具执行前的 Policy 结果。首轮端到端验证建议使用人工审核模式，便于确认 Gate、Evidence 和恢复流程。

对真实目标，建议同时在“设置 > 边界与风险 > Rules of Engagement”登记授权：范围根、排除模式、允许的 HTTP 方法、破坏性等级上限（0–4）、是否允许认证测试/Canary/OOB 回调。没有 RoE 时系统按保守默认执行（仅读/扫描）。你可以随时查看动作治理台账：每个写/利用动作都带破坏性指数、补偿动作、执行与回滚记录。


“目标与授权”页面把目标、RoE、风险模式、Benchmark 模式与证明通道合并到项目创建流程中：创建后即生成 `Proj · 目标` 项目并进入任务中心；RoE 保存后对当前项目生效，项目删除时一并清理授权与运行任务。
## 23. 设置数据与 Knowledge 服务

进入“设置 > 存储与 Knowledge”。

### 23.1 数据库

Windows 初验可以使用 SQLite。Kali 产品验证推荐 PostgreSQL + pgvector。页面应准确显示以下状态之一：内存、SQLite、PostgreSQL、PostgreSQL + pgvector 或连接失败。保存数据库配置需要受控重启，不支持把正在运行的任务无提示热切换到另一数据库。

### 23.2 Embedding

推荐配置：Provider `Ollama`、Model `bge-m3`、Base URL `http://127.0.0.1:11434`、Dimension 1024。执行 Ollama 探测和样例 embedding。保存并重启后，对已有文档执行重新索引；只保存模型配置不会自动为旧文档补齐向量。

### 23.3 Cross-encoder 重排

Kali Knowledge Stack 默认运行 Hugging Face TEI 并加载 `BAAI/bge-reranker-v2-m3`：Base URL `http://127.0.0.1:8081`、API Path `/rerank`。重排只处理 BM25、pgvector 和图谱通道融合后的有限候选集；服务不可用时检索回退到确定性融合排序。页面的“测试连接”应实际向 `/rerank` 发送 query/texts 请求，而不只是检查端口。

### 23.4 OpenSearch

OpenSearch 只负责 BM25 文本检索，不存向量。检查连接、索引名和 cluster health。索引是 PostgreSQL 权威 chunk 的投影，异常时通过 reindex 修复，不手工修改单条索引文档。

### 23.5 Neo4j

配置 Bolt URI、数据库、用户名和密码，执行连接测试。Neo4j 保存审核通过的知识图谱与资产攻击面投影；实体关系候选仍需在 Knowledge 页面确认。

### 23.6 对象存储

单机默认使用 `knowledge/objects`。原始文件保留为内容源，PostgreSQL 保存 URI、hash、版本和生命周期。需要远端对象存储时再配置 S3-compatible endpoint 和 bucket。

## 24. 检查工具

进入“设置 > 工具”。页面按能力层显示：内置 Agent 工具、原生 Tool Registry 适配器、Kali 二进制可用性、Metasploit RPC、ZAP/浏览器等可选能力、外部 MCP 工具。“已安装二进制数量”和“可调用 adapter 数量”不是同一个指标；缺少计划中会用到的工具时，按 Kali 指南安装并重新探测。

### 24.1 分析调试工具链（可选）：接入 Burp Pro

Burp 系列工具通过 Burp Suite Professional 的 REST API 工作。社区版没有 REST API，因此系统按“服务就绪、接入即用”设计：未配置 Pro 时工具状态显示未就绪但不影响其他能力。接入步骤：

1. 在 Burp Suite Professional 中打开 Settings → Suite → REST API，启用并复制 API key。
2. 把 API key 写入 Kali 的 `runtime/secrets/model-provider.env`（或系统环境变量）的 `NETSEC_BURP_API_KEY`。
3. 编辑 `configs/runtime.defaults.yaml` 的 `integrations.burp`：`enabled: true`，确认 `base_url` 与 Burp 一致（默认 `http://127.0.0.1:1337`）。
4. 重启控制面，在“设置 > 工具”中确认 `burp_*` 工具已进入目录。

`burp_status`、`burp_scan_status`、`burp_findings` 是只读操作；`burp_active_scan` 是真实动作，受 manual_review 门禁与 Scope 校验约束，dry-run 只预览不发送流量。Burp issues 属于候选/分析输入，经证据校准后才可作为报告证据。

### 24.2 系统内置 Web 测试工具

即使没有 Burp Pro，系统也内置完整的 Web 测试工具面：`http_replay`（请求编辑与重放）、`http_intruder`（插入点差分模糊测试，判据含状态码/长度/正则/时间窗/布尔差分）、`browser_verify`/`browser_challenge_solve`（Playwright 浏览器与 WAF 挑战处理）、`proxy_request`（代理转发验证）、`webshell_probe`（命令通道回显验证）、`spa_snapshot_record`（SPA 路由/API/DOM 快照）、`poc_contract_create/verify`（PoC 契约）、`cve_lookup`（指纹→CVE 情报）、`interaction_start/poll`（OOB 回调验证）。

| 你遇到的情况 | 使用的工具 | 说明 |
| --- | --- | --- |
| 需要重放/修改一个已捕获请求 | `http_replay` | 从流量 journal 或内联请求建模板，编辑后重放 |
| 需要模糊测试某个参数/插入点 | `http_intruder` | 按状态码/长度/正则/时间窗/布尔差分给出命中 |
| 页面被 WAF/JS 挑战挡住 | `browser_challenge_solve` + `browser_session_*` | 观察级执行挑战、保存 Cookie 并复用会话 |
| 目标是 JS 重型/SPA 页面 | `browser_verify` + `spa_snapshot_record` | 记录路由/API/DOM 与页面内 JS 结果 |
| 需要证明漏洞（防误报） | `poc_contract_create/verify` + Canary | 显式成功判据，命中才升级 |
| 识别出组件版本想查已知漏洞 | `cve_lookup` | 内置精选表 + cve MCP 补充 |
| 盲注/SSRF/XXE 需要回调证据 | `interaction_start/poll` | HTTP/DNS 双通道 OOB |
| 执行写/利用动作前 | `roe_check` + `action_register` | RoE 校验、破坏性指数与补偿登记 |

## 25. 配置 MCP

进入“设置 > MCP”。Kali 默认准备 GitHub Security、CVE 和 OSINT 三个 Connector。

每个 MCP 服务器的正确流程是：新建并保存服务器的 stdio 命令或 HTTP 地址；执行 probe（系统只调用 `initialize` 和 `tools/list`，不执行工具）；查看服务器发布的完整只读工具目录和 Schema；审核服务器来源、启动命令和完整目录；批准并启用整个服务器。

MCP 服务器是唯一审批边界，不逐个审核工具，也不为 MCP 工具设置单独的角色或阶段白名单。服务器批准并启用后，其当前工具和后续 probe 新发现的工具一起进入 Agent 工具目录；停用或撤销服务器批准会整体移除。Scope 和全局风险模式仍在实际调用时生效。MCP 返回的公开情报属于 Knowledge，不是目标现场 Evidence。

## 26. 维护 Knowledge

进入“Knowledge”。

### 26.1 添加内容

支持拖拽或选择 PDF、Word、Markdown、HTML 和文本文件，也可以输入 URL 抓取网页。上传后系统会保存原始对象、提取文本、清理编码和页面噪声、切分 chunk，并创建索引任务。文档列表应显示来源和文件名、当前版本和 hash、解析状态、chunk 数量、Embedding/BM25/图谱投影状态，以及启用、停用、更新、回滚和重新索引操作。

### 26.2 更新与回滚

上传同一来源的新内容会创建新版本。旧版本进入 superseded 状态，不应继续出现在 active 检索结果中。回滚会重新激活选定版本，并重建必要投影。重建/删除等长操作在后台执行并显示进度，不会占用前端连接。

### 26.3 搜索测试

在检索测试中输入问题，检查 BM25 和 vector 通道是否都命中、citation 是否包含文档/版本/chunk/hash、是否按需返回相邻 chunk 或父 section、图谱可用时是否有有界关系扩展、结果是否标记 `source=knowledge` 与 `evidence_eligible=false`。

### 26.4 图谱候选

Knowledge 角色可以从文档生成实体和关系候选。打开候选审核，确认实体标准化、关系方向、来源 chunk、模型和 ontology version。批准后投影到 Neo4j；拒绝时填写原因。

## 27. 管理 Skills 与学习推荐

进入“Skills”。系统显示技能插件、测试经验和学习推荐三类内容。

### 27.1 技能插件

普通插件目录结构为 `skills/<name>/SKILL.md`（可含 `references/` 与 `scripts/`）。把符合规范的包放入 `skills/` 后刷新页面即可发现，无需维护根索引；大型集合可携带 `index.json`。启用的插件会把 name、description、tag 等轻量信息暴露给 Agent；Agent 通过 `skill_search`/`skill_load` 使用，禁用后不进入自动目录。

### 27.2 测试经验

成功任务可以自动生成 Experience Skill 草稿。审核时检查是否去除真实目标、客户数据和凭据、是否引用足够 Evidence、适用/失败条件是否清楚、是否只沉淀方法而不复制旧任务结果。批准后发布；Experience Skill 不默认进入 Agent 自动搜索，在新任务开始前由用户显式选择。

### 27.3 学习推荐

系统按通道失败归因（例如 WAF 挑战、登录墙、上传过滤）跨通道聚合生成学习推荐，推荐带证据引用并建议对应 Skill。你可以在“Skills > 学习推荐”查看、忽略、排队，或直接“蒸馏”生成 Skill 草稿进入审核。

## 28. 情报治理

“设置 > 情报治理”仅 admin 可操作，管理系统自维护的三张审核表（统一交互：列表、筛选、批准/拒绝、审计留痕）：

- **CVE 学习候选**：指纹→CVE 闭环中，外部情报源命中的组件→版本→CVE 映射自动写入 `runtime/state/cve-learned.json` 作为候选。批准后并入确定性基线 `configs/cve-curated.json`，后续同一组件离线即可命中。
- **Payload 学习候选**：confirmed 通道验证记录的实际 payload 自动沉淀为候选（`runtime/state/payload-learned.json`），admin 也可手动提交。批准后并入 `configs/payload-library.json` 基线，`payload_generate` 生成时带 `learned` 来源复用。
- **能力学习与提议**（统一表，按“类型”列区分两类条目）：
  - **证据学习**：Host 确认发现自动蒸馏的漏洞模式（组件/类别/CWE/标题/验证条件/证据引用，`runtime/state/evidence-learned.json`）；批准后 `cve_lookup` 对同组件+版本返回（source=evidence_learned），Host 工作台引导展示“已沉淀学习”，后续测试可直接复用验证条件/PoC。
  - **探针规格提议**：Agent 在测试中发现新漏洞类时提议的探针规格（class/模板/VERDICT 标记/类别/CWE/证据标准/理由，`runtime/state/probe-spec-candidates.json`）；系统先做真实性与安全性校验（校验失败禁批），批准后由系统写入 `configs/probe-specs.yaml`（带审计字段），完成层自动扩展该类判定标记，后续模型按模板探测即可确认。

学习与提议的存储原则：待审状态在 `runtime/state/*.json`（可备份，不入 git）；批准后由系统写入 `configs/*.yaml/json` 基线（入 git、带审计）。确定性探针只保留少数兜底，新漏洞类一律走“Agent 提议 → 系统校验 → 人工审核 → 入库”。
## 29. 治理与自动化

“设置 > 治理与自动化”提供运行期治理能力：

- **Hooks**：before/after tool、pause、resume 钩子的 CRUD 与派发审计，用于观察或干预工具调用边界。
- **定时任务**：rescan / report 等定时任务与“立即检查”，用于周期性维护。
- **通知规则与 Outbox**：门等待、失败、预算超限等默认规则；通知进入 Outbox，SSE 订阅与桌面通知按规则投递。
- **密钥管理**：密钥加密存储、轮换与删除，页面不完整回显。
- **数据保留**：保留策略与自动清理（默认 dry-run，`NETSEC_AUTO_RETENTION=1` 时真删），可在 Web 触发。
- **配置审计与回滚**：配置变更自动快照（runtime-config / model-provider / mcp / subagent / agent-runtime），Web 可回滚。
- **本地模型发现**：自动发现本地 OpenAI 兼容端点。

## 30. 一条推荐的首轮路径

```text
设置 LiteLLM Provider/API Key
  -> 检查 PostgreSQL/pgvector/OpenSearch/Neo4j/Ollama
  -> 探测并审核 MCP
  -> 导入 Knowledge 并检查 hybrid retrieval
  -> 检查 Skills 与学习推荐
  -> 配置风险模式与 RoE
  -> 新建 Conversation
  -> 输入授权目标
  -> 确认 Scope
  -> Stage 1 资产发现/Web Surface
  -> 批准资产（默认自动批准；关闭自动批准时逐个审核）
  -> 创建 Host Handoff
  -> 批准 Host Start Gate
  -> Host 通道验证与 L1-L5/Evidence Judge
  -> 在深测看板查看通道状态、Canary 与运行统计
  -> 报告草稿/审核/最终版
  -> 审核 Experience Skill 与学习推荐
  -> 验证 pause/continue/fork/checkpoint/restart
```

## 30.1 复现一次 DVWA 覆盖基线（两条路径）

以下以 DVWA（http://192.168.78.1:9100/login.php，admin/password）为例，说明如何完整复现“新建项目 → 全自动深测 → 三项能力确认 → 成熟报告”的基准流程。

### 路径 A：纯 Web 操作

1. 打开控制台，进入“新建任务/目标与授权”，项目名任意；目标 URL 填 `http://192.168.78.1:9100/login.php`；风险模式选 `open_mode`（开放模式），配额按需（HTTP 探测 2000、深度目标 5 等），默认凭据/Canary/OOB 许可开启；创建后系统自动批准 URL 资产并启动 Stage 1。
2. 在 Agent Cockpit/任务中心观察 Stage 1：资产攻击面识别、Web 评估、Skill 装载自动完成；若出现“Host Handoff 待确认”卡片，点击批准放行（open_mode 下通常自动通过；若模型申请 mode_change，按卡片说明批准或保持 open_mode 后重试任务）。
3. Host 深测自动运行：通道验证、L1-L5、Evidence Judge 会持续推进，可在深测看板查看通道状态、工具与 Token 统计。
4. 运行结束后进入报告页：先有确定性草稿，随后 Report Writer 生成成熟“测试结果报告”与“过程审计报告”；报告会自动包含弱会话、DOM XSS、安装/配置页未授权可达等由系统侧确定性探针确认的发现（证据浏览器可索引“证据 N”）。
5. 审核并定稿：草稿 → 审核 → 最终版；中文/英文报告通过设置或页面语言切换。

### 路径 B：命令/API 操作

前置：控制面已运行（本地 `python -m netsec_control_plane --host 127.0.0.1 --port 8000 ...`，或经 SSH tunnel 访问 `http://127.0.0.1:18000`）。

```bash
# 1) 新建项目（幂等，返回 engagement_id）
curl -sS -X POST http://127.0.0.1:18000/engagements \
  -H 'Content-Type: application/json' -d '{
    "engagement_id": "eng_dvwa_baseline",
    "title": "DVWA baseline",
    "root_urls": ["http://192.168.78.1:9100/login.php"],
    "risk_mode": "open_mode",
    "quotas": {"passive_candidates":10000,"dns_verification":5000,"http_probe":2000,
               "port_scan":100,"deep_test_targets":5,"auto_approve_candidates":true},
    "proof_channels": [], "benchmark_mode": false,
    "allowed_methods": ["GET","HEAD","POST","PUT","DELETE","PATCH","OPTIONS"],
    "destructive_max_score": 4, "allow_authenticated": true,
    "allow_canary": true, "allow_oob": true, "demo_mode": false
  }'

# 2) 监控阶段/任务状态（阶段变为 host_pentest_running 后等待完成）
curl -sS 'http://127.0.0.1:18000/engagements/eng_dvwa_baseline/agent-runtime?lightweight=1'

# 3) 若 Host Handoff 因 mode_change_request_pending 等待人工，
#    保持 open_mode 并放行任务（等价于 Web 上“重试任务”）：
#    POST /engagements/{id}/agent-runtime/tasks/{task_id}:update
#    {"actor_id":"operator","status":"ready","clear_blockers":true,
#     "blockers":[],"summary":"keep open_mode; continue handoff"}

# 4) Host 终态后按需手动复验系统侧确定性探针（报告生成前也会自动执行）：
curl -sS -X POST 'http://127.0.0.1:18000/engagements/eng_dvwa_baseline/host-runs/{run_id}:run-capability-probes?actor_id=operator'

# 5) 生成/重新生成成熟报告：
curl -sS -X POST 'http://127.0.0.1:18000/engagements/eng_dvwa_baseline/report-writer:run?regenerate=true' \
  -H 'Content-Type: application/json' -d '{"actor_id":"operator"}'

# 6) 读取最新结果报告：
curl -sS 'http://127.0.0.1:18000/engagements/eng_dvwa_baseline/report?kind=results&view=latest&language=zh-CN'
```

验收基线（v1 最终版实测）：DVWA 21+ 项已确认（SQLi 盲注与数据库行回读、命令注入、LFI、反射/存储 XSS、上传、CSRF、CSP、默认凭据、弱会话、DOM XSS、setup 未授权、目录列举、phpinfo 等），三项能力全部为“已确认”；非 DVWA 目标（Python 标准库应用）12 项确认（SQLi/LFI/反射 XSS/开放重定向/登录门禁）；无假阳性。

## 31. 部署与升级

Windows 用于开发和静态验证，Kali 用于真实模型、数据库、MCP 和安全工具验证。

- 全新部署：按 [Kali 部署与人工验证指南](./Kali部署与人工验证指南.md) 路径 A 执行 bootstrap。
- 已有环境升级：按路径 B 执行增量升级，替换源码 / 配置 / 脚本后重启并分层回归。
- 运行维护：按路径 C 启动控制面与 Web、关机重启恢复、日志与状态维护。
- 从 Windows 浏览器访问：见部署指南第 18 章；不要直接把未启用认证的控制面暴露到非回环地址。

