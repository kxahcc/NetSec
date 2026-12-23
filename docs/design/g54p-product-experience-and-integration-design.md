# G5.4P 产品展示、操作面与联调详细设计

状态：**VERIFIED（2026-12-22）**：设计冻结、实现、真实 API/浏览器联调与 clean gate 均完成；不冒充 G5.4A live。
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、
`docs/design/v4.0-r4-product-capability-experience-design.md`、
`docs/design/frontend-experience-blueprint.md`、
`docs/design/repository-architecture.md`。

## 1. 目标与边界

G5.4P 位于 G5.3B 与 G5.4A 之间，先把 Web 产品操作面做到成熟、清晰、可信，再用真实
DeepSeek Flash 与外部场景验收能力。它不是单页美化，也不是虚构一套“看起来很强”的假数据，
而是建立统一的：

1. **产品信息架构**：用户在哪里、正在管理哪个项目、接下来能做什么、结果从哪里来；
2. **体验基座**：Shell、导航、项目上下文、视觉 token、状态组件、信息密度与响应式；
3. **能力呈现链**：真实 Capability Result/Normalizer/Projection/API 到页面的展示、
   配置、下钻与证据来源；
4. **操作闭环**：授权项目 → 选择/配置任务 → 运行 → 过程跟踪 → 发现/报告 → 导出；
5. **联调矩阵**：桌面/窄屏、中英文、空/加载/失败/部分/未知/阻塞/离线状态与真实浏览器验收。

不改变统一 Kernel/Harness/ToolRuntime/Evidence/Judge/Evaluator 架构；不在前端拼接
Finding/Verdict/Evaluator 成功，不新增领域固定 workflow，也不允许页面绕过项目 scope、RoE、
admission 或审批边界。

## 2. 当前体验基线与关键差距

2026-12-22 对 Kali 当前部署（`145115e75`）做了真实浏览器复核：

- 后端/服务已同步，页面确实是最新构建；G5.3A/B 只改 Harness、调度、恢复、压力门和指标类型，
  没有改页面布局，因此视觉没有明显变化是代码范围决定的事实。
- 首页/Agent 对话已有清晰导航、状态芯片、对话/上下文工作区和空态，但仍偏通用后台：
  浅色卡片层数多、圆角与阴影重复、第一屏缺少“安全行动台”的视觉重心和能力叙事。
- 生产实例没有项目时，资产测绘等页面只显示项目选择卡片，已有覆盖矩阵、关系图、
  provenance、报告和评审能力处于不可感知状态。
- 资产、分析、报告代码内部已有专业组件，但整体 tokens 仍是分散的卡片样式；
  多页共用 `WorkspaceOverview`、`ProductProjectContextBar`、`ProductMessagePanel`，
  适合从共享基座统一升级，而不是每页各写一套 CSS。
- 高级感必须来自：真实状态、清晰层级、可感知的能力边界、结构化结果、快速下钻、
  一致的操作反馈和数据可视化；不能来自装饰性图表、假 KPI 或空壳抽屉。

## 3. 统一视觉与布局语言

### 3.1 视觉 token

| 维度 | 目标 |
| --- | --- |
| 主背景 | 沿用 foundation 既有 `#f7f8fa` 与浅蓝/浅灰径向光，不另建一套 G5.4P 主题背景 |
| 主导航 | 保留既有浅色半透明侧栏与蓝色激活态；不用深色/海军蓝替换原始产品风格 |
| 主色 | 沿用既有 `--accent #2563eb` 与 `--accent-2 #0f766e`；不再引入青绿主题色 |
| 状态色 | 成功 `#15803d`、警告 `#b45309`、危险 `#b42318`、不可用灰；颜色不单独表达含义 |
| 面板 | 沿用 foundation 既有面板变量、边框、圆角与阴影；新增功能区只复用原有 token |
| 字体 | 标题 `-0.04em` 紧凑字距；正文 14px；元数据 12px；标识/hash 使用等宽字体 |
| 密度 | 指标最多 5 项；每页一个主问题、一个主 CTA；高级配置进入抽屉/折叠区 |
| 动效 | 200ms 以内、只用于状态过渡；支持 `prefers-reduced-motion` |

### 3.2 Shell 结构

- **浅色主导航**：保持原品牌标识、执行入口/项目/平台资源分组、蓝色选中态与设置入口；
- **顶部 Header**：保持原产品名、当前 workspace、控制面状态、默认 Flash 模型状态、语言与用户入口；
  项目上下文由 Project Command Bar 承担，不在顶部重复堆叠；这些值全部来自真实 API；
- **项目 Command Bar**：项目相关页面持续显示当前项目、risk mode、授权根域、项目计数、
  最近运行状态，并提供项目切换与管理入口；
- **内容画布**：统一 1440px 桌面与 390px 窄屏网格；主工作区不被卡片装饰挤压。

### 3.3 页面层级

```text
WorkspaceOverview
  ├─ eyebrow / title / one-sentence decision question
  ├─ status + actions
  └─ metric deck（真实值 / 缺测说明）

ProductProjectContextBar
  └─ project / risk mode / scope roots / counts / latest run

Primary workspace
  ├─ normal / empty / loading / partial / error / blocked / offline
  └─ inspector / graph / table / report / evidence drilldown
```

禁止在同一行放多个互相竞争的主 CTA；禁止把 ID/hash/内部状态码作为主标题；禁止用空卡片占位。

## 4. 共享组件合同

| 组件 | 责任 | 必选状态 |
| --- | --- | --- |
| `WorkspaceOverview` | 页面问题、真实状态、最多 5 项指标与主操作 | loading / measured / unavailable / error 说明 |
| `ProductProjectContextBar` | 当前项目、risk mode、scope、计数、最近运行与切项目 | 无项目 / 有项目 / loading / 离线 |
| `ProductMessagePanel` | 空、待办、阻塞、错误、只读、不可用状态 | icon、原因、下一步、单一主操作；禁止裸异常 |
| `ProductCoverageMatrix` | 覆盖面状态与数量 | observed / negative / unknown / blocked / unavailable |
| `ProductRelationPanel` | 图与表等价面、筛选、选中 provenance | 无关系不画推断边；截断说明 |
| `ProductResultPanel` | 结构化结果与 provenance | 摘要 + 结构化字段 + 技术详情折叠 + 截断标记 |
| `RuntimeV3RunPanel` | Run 身份、状态、步骤、决策、Observation/Evidence/Artifact、报告 | 运行中 / 等待 / 取消 / 恢复 / 终态 / 失败 |
| `ContextInspector` | 上下文、cache、memory、工具、compaction、缺失说明 | 未采集与真实 0 明确区分 |
| `AgentTree` | root/child 委派、预算、状态、证据指针 | 无节点 / 部分完成 / 阻塞 |
| `ProofChain` | Claim → Evidence → Artifact → Verdict | 缺失链节点明确标记，不补写结论 |

## 5. 逐页详细设计

### 5.1 Agent 对话（自由入口）

- **用户问题**：我可以用自然语言让 Agent 做什么？它会如何确认项目授权和启动？
- **首屏**：命令区标题、能力边界提示、会话历史、对话工作台、上下文检查器；
- **操作**：新建会话、输入目标、项目授权确认、显式确认/覆盖本次 TargetContext 与 ContinuityMode、
  启动 Run、查看运行、停止/恢复；竞争语境必须同时确认已注册 Adapter；
- **无项目**：展示三步引导（授权项目、选择范围、提交目标），保留项目经理入口；
- **有项目**：项目条显示 scope/risk；无会话时显示真实 quick-start 与建议；
- **数据**：`/health`、`/model-provider`、projects、work sessions、run view、admission、runtime catalog
  （按需加载 Adapter）；项目默认 TargetContext/Continuity 来自 ConfigSnapshot，运行值由 operator
  确认后冻结进 RunContract；
- **状态**：未选项目、空会话、加载、失败、授权待确认、运行中、暂停、取消、部分、终态。

### 5.2 专业模式

- **用户问题**：在已有授权项目上，我如何明确选择交付合同与起始 Preset/Role 并启动专业任务？
- **首屏**：项目前提卡 + 模板/合同摘要 + 任务表单 + 会话追踪；
- **配置**：交付方式（报告/flag/Evaluator/trace/repair）、task type、Preset、Role、目标环境、
  continuity、Adapter、能力包、环境 profile、max steps；仅从真实目录选项驱动；
- **状态**：无项目不创建新项目，只引导项目管理；专业任务版本不可静默漂移。

### 5.3 项目管理

- **用户问题**：我授权了哪些项目、scope/RoE/资源政策是什么、项目是否健康？
- **首屏**：项目组合概览、项目卡/表、当前项目详情、创建/编辑入口；
- **项目详情**：授权根域/拒绝项/risk mode/配额、assessment focus、资源策略、材料、触发器、
  **默认运行目标语境/连续性**、config snapshot 历史；
- **操作**：创建、编辑、切换项目、配置资源矩阵、上传/导入仓库、管理触发规则；
- **边界**：项目是长期授权容器；不把“目标与授权”伪装成另一条 workflow。

### 5.4 项目任务

- **用户问题**：当前项目正在做什么、有哪些会话和 Run、哪里被容量/审批/清理阻塞？
- **首屏**：项目任务命令台 + 状态筛选 + 分页列表 + 选中 Run 详情；
- **内容**：WorkSession 来源、状态、最近运行、token/cache/成本摘要、证据/报告入口；选中 Run
  带 `operation_id` 时展示真实 Sustained Operation 状态/预算/等待/清理/Run 历史；
- **操作**：继续会话、取消/暂停/恢复、Operation pause/resume/cancel/signal、打开资产/报告、
  按状态下钻；
- **状态**：空项目、空任务、排队、运行、暂停、恢复、部分、失败、截断。

### 5.5 资产与测绘

- **用户问题**：在授权范围内真实发现了什么、覆盖到哪里、哪些仍未知、证据来自哪里？
- **结构**：项目条 → 指标条 → perspective 选择器 → summary → Tabs（资产/覆盖/发现/关系）
  → 表格或图 → 右侧 inspector；
- **perspective**：攻击面、Web/API、云资源、供应链、Host/AD、源码；只改变默认组织与
  下钻，不隐藏真实数据、不触发固定 workflow；
- **可视化**：类型构成条、覆盖健康条、覆盖矩阵、Cytoscape 关系图与表格等价面；
- **空态**：区分无项目、无数据、筛选无匹配、关系未规范化、loading、error、scope denied；
- **数据**：`/overview`、`/read-model`、`/relations`、`/admission`、project config。

### 5.6 运行分析

- **用户问题**：项目累计与选中 Run 的成本、cache、上下文、工具、委派、恢复和异常如何？
- **结构**：双 scope 标签、KPI、异常卡、Harness 面板、AgentTree、Timeline、上下文/决策/
  Evaluator、证据和报告下钻；
- **规则**：累计与稳态 cache 分开；缺测显示未采集；cache < 90% 或 context 高水位必须显眼但不伪造原因；
- **状态**：无项目、无 Run、选中 Run 无遥测、running、partial、failed、offline。

### 5.7 报告与证据

- **用户问题**：最终交付是什么、哪些发现被 Judge 证明、ProofChain 是否闭合、能否导出？
- **结构**：项目 Dossier / Run Report 双视图、ReportBlock 阅读器、ProofChain、
  Evidence/Artifact 检查器、Evaluator/交付权威状态、Markdown/JSON 导出；
- **规则**：报告块均有 availability/provenance/source_run_ids/evidence_ids；
  模型文字不能覆盖平台终态；证据哈希/size/URI 可回查。

### 5.8 资源目录

- **用户问题**：系统安装了哪些 MCP/Skill/Knowledge、健康状态如何、在哪些项目启用？
- **结构**：统一目录指标、类型筛选、健康筛选、资源卡、项目只读启用矩阵、MCP Probe；
- **操作**：只读检查与受控 probe；不能在项目页绕过全局安装/审批。

### 5.9 知识库

- **用户问题**：知识源有什么、索引/检索是否健康、BM25/混合/图检索如何配置？
- **结构**：知识源与文档、检索测试、知识图谱、图候选审核、后端状态；
- **配置**：默认 BM25；向量/重排/图扩展按需显式启用并展示缺失依赖与影响；
- **状态**：未建索引、索引陈旧、后端不可用、来源被截断、候选待审核。

### 5.10 技能

- **用户问题**：有哪些 V3 Skills、分类/可用性/项目启用边界是什么？
- **结构**：Skills 页负责全局技能目录、详情、资源、全局启用与新建运行时 Skill；项目级技能归属
  统一由 Project Management 的 Resource Policy Matrix 与 Resource Catalog 的项目标签呈现，
  不在 Skills 页复制第二套项目配置入口；
- **规则**：`skills/` 是外部集成语料，只显示有的内容，不造 skill 健康或成功率。

### 5.11 系统设置

- **用户问题**：模型、路由、思考强度、环境、工具、存储、检索、网络策略和凭据当前如何生效？
- **结构**：设置域导航、当前生效值/来源/消费者、校验/回读、保存反馈；高级项折叠；
- **分区**：模型 Provider/Catalog/Role 绑定、Reasoning/预算、运行策略/Admission/Notification、
  环境与工具、Knowledge/Vector/Reranker/Graph、凭据与存储；
- **边界**：默认 Flash；不默认 Pro；不开放普通用户编辑系统 Prompt；危险设置需明确确认。

## 6. 跨页操作闭环

1. **自由探索**：Agent 对话输入目标 → 授权确认/创建项目 → 运行 → 跟踪 → 结果/报告；
2. **专业交付**：项目管理建项目 → 专业模式选择合同/起始 Preset/Role → Run → Evaluator →
   报告/flag/trace/repair；
3. **项目持续运营**：项目任务查看多会话/Run → 资产与测绘看积累结果 → 分析看成本/cache/
   异常 → 报告交付；
4. **平台配置**：资源目录/知识/技能/设置配置全局能力 → 项目 policy 二层启用 → 新 Run 生效，
   不修改历史证据。

## 7. API 与数据联调原则

- 页面只消费已有 canonical API/read model；不得前端推断 Finding、Verdict、Evaluator 成功、
  coverage 或 final report；
- 每个空态/缺测态都要能指向“尚无 producer / 被策略阻塞 / 尚未运行 / 数据被截断”的真实原因；
- 若页面需要的新聚合字段不存在，后端扩展也只能加 typed read model/API，不得在页面里从多个
  Run 临时拼接事实；
- G5.4P 重点联调接口：
  `/health`、`/model-provider`、`/runtime-v3/projects`、`/projects/{id}/overview`、
  `/read-model`、`/relations`、`/analytics`、`/reports`、`/resources`、`/knowledge`、
  `/skills`、`/runtime-config`、`/runtime-policy`。

## 8. 响应式、i18n 与可访问性

- 桌面 1440×1000 与窄屏 390×844 均验收；文档级横向溢出必须为 0；
- 所有新增文案同时提供 zh-CN/en-US，英文词典不得含中文；状态/按钮/输入须有 aria-label；
- 颜色不是唯一信息通道；焦点可见；表格/图/节点可键盘操作；
- 长文本、ID、hash、JSON 必须截断/折叠/复制友好，不撑破布局。
- 界面语言通过 `response_language` 冻结进 RunContract，模型生成的观察、声明、摘要和报告叙述
  跟随该语言；命令、代码、工具/能力 ID、hash、协议字段、URL 与目标/工具原文不翻译；
- 系统 UI 文案与用户/项目/外部语料/证据原文分开处理。来源数据保持原语言，不把数据原文误判为
  UI 词典缺失，也不在浏览器端机器翻译证据或历史报告；
- 报告页以 canonical `ReportView.markdown` 的最终报告正文为主阅读区，哈希、来源版本和投影信息
  放入技术详情；结构化 `ReportBlock` 继续作为证据与分析视图。

## 9. 实施子阶段

| 子阶段 | 范围 | 退出条件 |
| --- | --- | --- |
| G5.4P-0 | 详细设计、逐页审计、视觉 token 与组件合同 | 本文冻结；路线与台账登记 |
| G5.4P-1 | 深色 Shell、Command Header、项目 Command Bar、WorkspaceOverview、状态面板、全局 CSS 基座，覆盖 Agent/Professional/Projects/Tasks | 真实浏览器可见层次和密度升级；空/正常/错误/窄屏通过 |
| G5.4P-2 | 资产与测绘、关系图/表等价面、检查器、覆盖矩阵、运行分析与报告证据页 | 用真实 API fixture 浏览器验收，无假数据/横向溢出 |
| G5.4P-3 | 资源目录、知识库、技能、设置与项目二层配置 | 配置可见、可保存、可回读；缺测/未启用状态明确 |
| G5.4P-4 | 真实 API + Kali/隔离实例浏览器全矩阵、i18n、390px、console/网络检查 | 0 console error、0 失败请求、0 文档溢出；clean gate |

## 10. 验收矩阵

- 导航/项目切换：保留选中项目与刷新状态，不串会话；
- Agent/Professional/ProjectTasks：操作闭环可用，空项目引导正确；
- 资产/覆盖/关系/检查器：图与表一致，来源与证据可回查；
- Analytics/Report：累计与稳态分开，缺失不显示 0，ProofChain 可下钻；
- Resources/Knowledge/Skills/Settings：真实 readback，禁用/缺依赖状态明确；
- 中英文：无裸 key、无英文页面中文、无中文页面未翻译英文标签；
- 1440×1000 与 390×844：无文档级横向溢出、无遮挡、主操作可见；
- 浏览器 console error=0、失败请求=0、无空白页面与假数据。

## 11. 与 R5 路线的关系

G5.4P 是 R5.0 的正式插入阶段，位于 G5.3B 与 G5.4A 之间；完成后 G5.4A/B 在成熟产品面上
做真实模型/平台 live acceptance，G5.4C 再使用真实 live 样本做领域深度展示收口。
任何 G5.4P 页面实现都必须保持同一 Kernel/ToolRuntime/Evidence/Judge/Evaluator，不新增
领域 workflow。

## 12. 实现与联调记录

- 功能区体验基座落地到 `g54p-experience.css`、`ProductMessagePanel`、`ProductProjectContextBar`
  与 Agent MissionDeck：富状态面板、项目信息条与任务指挥区；不重写原 Shell 主题。
- 视觉校准：撤回深色导航、海军蓝项目条、青绿主题、侧栏 Runtime 卡与自建背景，恢复原有浅色
  蓝白产品风格；新增区域仅复用 `--accent`、`--accent-2`、`--ink`、`--muted`、`--line` 等原 token。
- Agent 自由入口在无运行状态使用全宽 Mission Command，空会话壳不再占据首屏；授权确认与启动错误
  优先占用对话主画布，不再被欢迎卡压到折叠区域。
- 资产/测绘、运行分析、报告、项目任务使用真实项目读模型；重复的资源准入大面板在资产与专业页
  收起为仅在阻塞时出现的状态提示；关系图增加交互提示与可读节点/边字号，关系表保留键盘等价面。
- 专业模式区分“尚未选择任务”与真实 0 次运行；知识图谱在空数据时显示可行动的候选审核引导，
  并修复 Cytoscape 卸载清理会清空 React 空态的真实浏览器问题。
- 联调使用隔离控制面与正式 `RuntimeV3ProductStore` / `RuntimeV3SQLiteStore` 写入的 canonical
  Project、WorkSession、Run、ModelDecision（含 usage/context_sample）、Observation、Evidence、
  Verdict 和 Report 数据，未在前端拼接假结论或假 KPI。
- 验证结果：`npm --prefix apps/web run build` 全通过（4584 个双语 locale key、36 个 JS chunk、
  bundle budget 通过）；`test_runtime_v3_frontend_contract.py` 30 passed；真实 API 浏览器矩阵在
  隔离实例与 Kali 均覆盖 11 页面 × 中英文 × 1440/390 共 44 状态，0 文档横向溢出、0 裸 locale key、
  0 console/page error、0 非中止失败请求。隔离实例英文界面出现的中文仅来自已存储任务文本、报告
  或外部技能语料，不属于 UI 词典。
- clean gate：代码提交 `70282c0023255372c1b857bab8a6eec3f2cc76c5` 上
  `release_regression_gate.py` 通过：unit `1373 passed, 2 skipped`、guard `42 passed`、Runtime V3
  R1 `322 passed`、前端 typecheck/build 通过，`dirty=false`、`failures=[]`。
- 视觉校准后续提交 `f62de6c0f973d797e27fe80a1d02294301bb0d9e` 未触碰 runtime/harness；复验
  `npm build`、定向 fast gate（30 passed）与本机/Kali 44 状态矩阵均通过。
- Kali：`/home/kali/netsec` 已同步至视觉校准提交 `f62de6c0f`，控制面重启后 `/health` 为
  `status=ok`、`build_revision=f62de6c0f`；远端 44 状态浏览器矩阵 0 溢出、0 裸 key、0 失败。
- 阶段清理：本机 `cleanup_dev_tmp.py --older-than-hours 0 --no-system-temp --apply` 释放
  `10,337,619` bytes、`errors=[]`；13 个既有 0-byte ACL 锁定目录按策略保留。
- 诚实边界：本轮不调用真实模型或外部平台，G5.4A/B live acceptance 仍在其后执行。

## 13. 2026-12-23 展示、i18n 与交互复核补正

- 语言闭环：`response_language` 从 Agent 对话、专业模式、Quick Start 贯通到
  `WorkSessionRunCreateRequest`、`RuntimeV3RunRequest`、`TaskSpec`、
  `ModelVisibleContext` 与子 Agent；系统 Prompt 明确要求模型生成内容跟随所选语言，同时保留
  命令、代码、工具/能力 ID、hash、协议字段、URL 和目标/工具原文。确定性报告标题与兜底文案
  使用同一语言，历史已存报告不回写。
- 报告与结果阅读：Run Report 将最终 Markdown 渲染在主要阅读区，技术详情只保留来源与哈希；
  确认发现与 ProofChain 去掉标题/摘要重复，主卡 ID 采用可悬停的紧凑表示。
- 操作与配置：Agent 对话上下文栏加入运行中/暂停态的暂停、恢复、取消控制；主 Agent 的角色
  目录正确显示“可委派”；关系表提供与关系图等价的“查看来源”入口；任务与报告在窄屏选择后
  自动定位详情；核心筛选 Select 补齐 aria-label。
- 分析与上下文：运行分析展示累计/稳态缓存对照、冷启动样本、上下文水位、压缩保留比、活跃/
  常驻工具与工具延迟 P95；上下文检查器增加独立 Harness 诊断区，缺测仍显示“未采集”。
- 资源边界：UI 新建 Skill 写入运行时目录 `runtime/approved-skills`，不再修改 Git 跟踪的
  `skills/` 语料；Skill 详情显示 `netsec://skills/...` 逻辑 URI。
- 窄屏：390×844 下 Agent 对话隐藏重复概览指标与装饰支柱，项目条元数据改为横向滚动，
  首个主操作（目标输入）位于首屏内；任务/报告选择后主动滚动到详情。
- 验证：干净提交 `90c5d4336` 通过完整 release gate（unit `1379 passed, 2 skipped`、guard
  `42 passed`、R1 `322 passed`、前端 typecheck/build/i18n/bundle 全通过、`dirty=false`、
  `failures=[]`）；隔离业务数据实例 11 页面 × 中英文 × 1440/390 共 44 状态矩阵 0 横向溢出、
  0 裸 key、0 console/page error、0 失败请求；390×844 Agent 首屏 composer 完整可见。
- 诚实边界：旧 fixture/历史任务正文、证据原文与报告内容保持原语言；本轮不调用真实模型，
  G5.4A/B live acceptance 仍按路线执行。

## 14. G5.4A 前置设计补口

- [`G5.4A 本地授权 Lab Live Acceptance 设计卡`](g54a-local-lab-live-acceptance-design.md)：明确
  DeepSeek Flash 模型、lab 授权边界、A1–A4 场景、预算/cache/context/recovery/cleanup 验收、
  证据留存与失败处理；
- [`Agent 执行语境与项目默认设计卡`](g54p-agent-execution-context-design.md)：项目默认
  TargetContext/Continuity 与 Agent 授权卡/输入区 per-Run 覆盖，competition Adapter 阻塞；
- [`Sustained Operation 可见性与控制设计卡`](g54p-sustained-operation-visibility-design.md)：typed
  Operation view、项目授权 API、预算/等待/清理/Run 历史与控制，不新增执行状态机；
- [`G5.4C 领域深度展示收口设计框架`](g54c-domain-presentation-closure-design.md)：冻结共享层、
  14 域映射、逐域设计卡模板和 G5.4A 后样本驱动的 DoR；具体高工艺域卡在真实样本后补写。
