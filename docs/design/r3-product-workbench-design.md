# R3 统一工作台与核心操作页设计

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

## 1. 现状审计与实现边界

进入 R3 前，前端仍以 V2 Mission/Engagement/Operator Intake 为主：

- `cockpit`、`scope`、`tasks` 仍通过旧 `/engagements`、Mission、Conversation 与 legacy run 入口拼接，不消费
  `/runtime-v3/projects`、WorkSession、项目任务、项目读模型等 R2 产品 API；
- 导航是一维工作区列表，没有“执行入口 / 项目 / 平台资源 / 系统”分组，也缺少独立“项目管理”页面；
- `ScopePage` 同时承担授权项目、旧 RoE/Benchmark 模式与专业任务入口，页面职责混杂；
- `TaskCenterPage` 以全局 Run 为中心，而不是项目上下文下的项目任务视图；
- Agent 对话没有 WorkSession 隔离，不能表达式地完成“用户意图 -> 项目授权确认 -> Run 卡 -> 后续 Run”的闭环；
- 现有 Runtime V3 Run 展示组件、Ant Design 设计系统、CSS token、i18n 机制与响应式壳可以复用，不能推倒成裸文本页面。

R3 的实现边界：

- 页面与产品业务逻辑只消费 R2/Runtime V3 真实 API；不恢复旧 V2 执行入口或新造第二套状态；
- Kernel、Judge、Evaluator、Settlement 与模型命令协议保持不变；
- 不在前端解析模型命令、推断状态或生成查询 DSL；
- Agent Chat、Professional Task、Project Management、Project Tasks 共用项目与 Run 的真实读模型和证据链，
  但保留独立会话列表与追踪上下文；
- 资产/分析/报告/MCP/技能/知识/设置属于 R4 深化范围，R3 保留已有页面并接入统一导航与项目上下文，
  不在 R3 伪造尚未接入的 producer。

## 2. 统一页面壳与导航（U3.1）

### 2.1 导航分组

左侧固定导航按职责分组，不再按接口或旧工作流分组：

```text
执行入口
  Agent 对话           /agent
  专业模式             /professional
项目
  项目管理             /projects
  项目任务             /project-tasks
  资产与攻击面         /assets        （R3 接入，R4 深化）
  运行分析             /analytics     （R3 接入，R4 深化）
  报告与证据           /reports       （R3 接入，R4 深化）
平台资源
  技能                 /skills
  知识库               /knowledge
系统
  系统设置             /settings
```

旧路由保持重定向：`/scope -> /professional`、`/tasks|/runtime|/task-center|/host -> /project-tasks`；
`/` 与 `/chat -> /agent`。导航选中态、页面标题、面包屑和文档标题使用同一工作区定义。

### 2.2 ProjectContextBar

所有项目作用域页面顶部使用同一个 `ProductProjectContextBar`：

- 当前项目标题与 `project_id`（次级元数据）；
- 授权根目标摘要（最多显示 3 个，其余折叠）；
- 当前配置版本、Run/会话数量与最近状态；
- 项目切换 Select（仅列出当前用户可见项目）；
- 无项目时显示单一主操作入口“去项目管理创建/选择”。

切换项目是明确边界：

- 清理当前页面草稿（Composer、筛选器、选中 Run/Session）；
- 不改变会话/项目的历史记录；
- 同步写回旧页面读取的当前 engagement ID，避免同页 R3/R4 页面选择漂移；
- 若 URL 中有 Run/Session 不属于新项目，丢弃该选择并显示上下文已切换，不静默复用。

### 2.3 页面骨架与视觉

- 沿用现有 CSS token、Ant Design、`WorkspaceOverview`、`Panel`、`Badge`、`AdvancedSection`；
- 新增 R3 页面使用三栏/双栏响应式网格：ContextList / Main / Detail Rail，窄屏按顺序堆叠；
- 卡片以标题、状态、scope、来源为扫描顺序，内部 ID/hash 仅次级显示；
- 每页最多一个主 CTA；筛选区和高级配置默认折叠；
- 所有用户文案走 `L()`，中英文 key 同时提供，禁止裸 key 与混合内部枚举名；
- 390x844 下不允许文档级横向溢出，主 CTA 与项目切换器必须可用。

## 3. 产品 API 前端层

新增 `apps/web/src/product/product-api.ts` 与 `apps/web/src/types/product-v3.ts`，集中封装：

- Project：`listProjects`、`createProject`、`getProject`、`renameProject`、`expandProjectScope`、
  `listConfigSnapshots`、`getResourceOptions`、`updateResourcePolicy`；
- WorkSession：`listWorkSessions`、`createWorkSession`、`createProjectWorkSession`、
  `getWorkSession`、`updateWorkSession`、`startWorkSessionRun`；
- Project Reads：`getProjectTasks`、`getProjectReadModel`、`getCapabilityResults`、`getRunAgentTree`；
- Runtime：复用 `runtimeV3Run`、`runtimeV3Catalog`、控制与审批、artifact 下载、SSE 事件流。

API 客户端只做请求/错误映射，不在前端拼内部合同字段；项目、会话与 Run 的身份由后端返回。

后端为 R3 补齐三个真实产品读能力：

1. Catalog 增加 `presets`、`target_contexts`、`continuity_modes`、`delivery_modes`，Professional Mode
   的选择项全部来自 catalog；
2. `GET /runtime-v3/projects/{id}/resource-options` 返回当前全局 installed/approved 资源与项目策略，
   供项目管理资源矩阵使用；
3. `ProjectRunBrief` 增加 `delivery_mode` / `adapter_id`，项目任务 API 支持来源、状态、任务类型、
   持续性与交付方式筛选；`AgentTree` 增加 objective、task/max_steps、terminal summary 与 evidence 计数。

## 4. Agent 对话（U3.2）

### 4.1 页面结构

- 左：Agent Chat WorkSession 列表，按“已绑定项目 / 未绑定”分组；每项显示标题、最近 Run 状态与时间；
- 中：对话流与输入区；
- 右：可折叠 ContextInspector / DecisionPanel / AgentTree 面板；
- 顶部：当前项目上下文（未绑定时显示“尚未授权项目”，不显示假项目）。

### 4.2 操作逻辑

1. 输入区接受自然语言目标；首次发送时创建 `agent_chat` WorkSession（标题取用户输入前 60 字，后续可编辑）；
2. 不直接启动 Run。先显示 **Authorization Confirmation Card**：
   - 当前项目：项目名、精确授权 roots、风险模式与资源摘要；
   - 主操作：`确认并在当前项目运行`；
   - 次操作：`切换项目` / `去项目管理新建`，或无项目时仅显示后者；
3. 只有点击确认后才调用 `POST /work-sessions/{id}/runs`，传递 `project_id`、objective、`preset_id=main`；
4. 首次确认后，该 WorkSession 绑定项目；后续输入在同一 WorkSession 中作为新 Run，不混入 Professional Task；
5. 每个 Run 以 Run Card 展示 objective、状态、role/preset、证据/报告摘要；可展开 Run 时间线、AgentTree、
   ContextInspector、DecisionPanel 或跳转项目任务/报告；
6. 可将当前目标预填到 Professional Mode 的“新建专业任务”草稿，但绝不把 Agent Chat 历史合并进专业会话。

Agent Chat 不实现“从自由文本猜目标/自动创建项目”的解析器；项目选择与授权边界必须由操作员确认。

### 4.3 ContextInspector 与 DecisionPanel

- ContextInspector 只投影 RunViewModel 的真实字段：root/active agent、能力包、环境、模型/缓存/token、
  observation/evidence 计数、harness_metrics 的 active tools/context/delegation/memory 采样；缺失显示未采集；
- DecisionPanel 只展示结构化 `actions`、timeline 中的 decision/reflection 摘要及真实 decision summary；
  不展示私有 chain-of-thought，不从 prose 推断决策；
- AgentTree 使用 `/runs/{id}/agent-tree`，显示 role/preset/objective/status/budget/result/evidence count。

## 5. 专业模式（U3.3）

### 5.1 页面结构

- 顶部固定 ProjectContextBar；无项目时只显示“去项目管理创建/选择”，不提供隐式创建或任务表单；
- 左：当前项目内 `professional_task` WorkSession 列表，显示 Preset/Role、交付方式、环境与最近状态；
- 主区：新建/当前任务配置或该会话的 Run 追踪；
- 右/下：当前 Run 的 AgentTree、EvaluatorTrace、Evidence、Report 快捷入口。

### 5.2 新建任务表单

主可见字段：标题、目标、Task Type、起始 Preset、Role、TargetContext、ContinuityMode、交付/验证方式。
高级折叠：环境、能力包、Adapter、任务包、最大步数、资源目标/资产。

- Preset、Role、TargetContext、ContinuityMode、Delivery Mode 均来自后端 catalog；
- 选择 `evaluator` / `flag` 等交付方式时，只有存在真实 Adapter/Evaluator 才允许；否则明确禁用并解释；
- 创建顺序：
  1. `POST /projects/{id}/work-sessions`（professional_task + objective + delivery_contract）；
  2. `POST /work-sessions/{id}/runs` 启动该会话的首个或后续 Run；
  3. 启动后页面切换为会话/run 追踪，展示 `operation_id`（sustained 时）与真实状态。
- 编辑会话配置会创建新 WorkSession version，只影响未来 Run；历史 Run 保留原配置快照。

### 5.3 专业追踪与 EvaluatorTrace

- Run 详情复用 `RuntimeV3RunPanel` 的结构化标签页；
- EvaluatorTrace 单独卡按用户可见语义展示每次 feedback 的 status、score、message 与 artifact 下载入口；
  sequence、submission_id 与 artifact 指针只保留在 typed API/技术 JSON 导出，不作为主文案；
- `pending/rejected/unknown/unreachable` 原样显示，不能显示为成功；无 evaluator 显示“未配置外部判定”，
  不显示空表；
- sustained 会话显示 Operation 区：operation_id、当前/最近 run、状态、等待/阻塞原因；
- Agent Chat 会话永不出现在专业模式列表中。

## 6. 项目管理（U3.4）

### 6.1 页面结构

- 顶部：项目数、当前项目累计资产/发现/报告、配置版本；主操作“新建项目”；
- 左：可搜索项目列表，卡片显示标题、目标摘要、配置版本、Run/会话数量、创建时间；
- 主区：当前项目
  - Authorization & Scope：roots、risk mode、objectives、RoE notes；编辑名称与扩域；
  - Resource Policy Matrix：capability packs / environments / skills / MCP / knowledge 五类 enabled/disabled；
  - Project Overview：Assets/Findings/Reports/Runs/WorkSessions 真实计数、最近任务入口、配置历史；
  - Agent Chat / Professional Mode 快捷入口（仅带项目上下文，不隐式启动 Run）。

### 6.2 创建与编辑

- 创建抽屉只要求项目名 + 至少一个规范化目标；risk mode、objectives、RoE notes、quotas 在“授权与配额”折叠区；
- 后端 canonical 校验错误直接显示为可操作文案；成功后选中新项目、关闭抽屉、回读项目详情；
- 改名走 `PATCH /projects/{id}`；scope 扩展走 `POST /projects/{id}/scope-roots`；
- 资源策略抽屉按五类选择 `none / allowlist / all_installed`，只展示 resource-options 返回的已安装资源；
- 保存前后对比 current snapshot/version，成功后 invalidate 项目与读模型查询；
- 任何编辑不启动 Run，不改写历史 Run 的 config/scope snapshot。

## 7. 项目任务（U3.5）

### 7.1 页面结构

- ProjectContextBar 固定项目；
- 左：项目 Run 列表，按来源（Agent Chat / 专业模式）、状态、任务类型、Delivery Mode、持续模式筛选；
- 中/右：选中 Run 详情，包含：
  1. Overview / frozen provenance（work session/version/config/scope/role/preset/context/continuity/operation）；
  2. AgentTree；
  3. 复用 `RuntimeV3RunPanel` 的 Findings/Timeline/Evidence/Execution/Approvals/Evaluator/Artifacts/Report；
  4. 暂停/恢复/取消/审批操作，带成功/失败反馈并刷新真实状态。

### 7.2 状态与恢复

- 无 Run：说明可从 Agent Chat 或 Professional Mode 在同一项目启动；
- 运行中：显示真实状态与最新更新时间，提供暂停/取消；
- paused/waiting：展示 terminal reason/wait 信息与恢复条件；
- terminal/partial/failed：保持原始终态与 terminal reason，不伪装成功；
- 来源会话被删除/缺失：显示“来源不可用”，不猜测归属；
- 长列表分页/筛选以后端 API 为权威，不把筛选结果误当全量。
- 运行详情、报告页和项目卷宗都提供用户交付报告阅读区：直接显示当前语言的专业报告，阅读器顶部
  必须有可见的 `中文 / English` 切换；前端以 GFM + KaTeX 渲染 Markdown、表格、代码块、链接
  与数学公式，并按当前语言导出。历史 canonical Markdown 不出现在 UI 页面；
- 报告按任务域呈现：CTF 为 WP（题目理解、思路、推导/利用、验证、结果与限制）；漏洞/渗透为
  执行摘要、范围、方法、逐项分析/PoC、风险/影响、受影响目标、修复建议与限制；逆向/取证/密码
  为技术分析；Recon/OSINT 为范围、来源、暴露面与关系。报告正文不出现平台 ID、hash、内部路径、
  raw stdout/bytes 或内部状态枚举；
- 确认发现卡片与抽屉在存在官方 accepted 交付结果时，优先展示已验证 flag/answer；分析摘要与
  证据使用可读文本，内部 sequence、提交 ID、hash、claim/verdict/evidence ID 只保留在 typed
  projection 与技术 JSON 导出，不进入主界面。Judge accepted 仍在证明链中单独表达，不展示为
  已验证提交；
- 证据、执行观察、动作和证明链卡片只显示有界可读摘要与用户标签；原始技术内容通过受控
  artifact 下载或技术 JSON 导出查看，证据抽屉不展示内部 ID、hash 或原始记录转储。桌面和
  390×844 窄屏均不得出现原始长文本刷屏或页面横向溢出。

## 8. R3 视觉、可访问性与浏览器验收（U3.6）

### 8.1 状态矩阵

每个页面至少覆盖：No project、Empty、Loading、Running/Pending、Partial、Failed/Blocked、Permission/Scope denied、
Read-only/Offline。错误状态必须提供可读原因与下一步，不显示裸异常或假零值。

### 8.2 验收矩阵

- 视口：1440x900 桌面、390x844 窄屏；
- 语言：zh-CN、en-US；
- 核心路径：
  1. 新建项目 -> 项目回读/配置快照 -> 切换项目；
  2. 项目内创建专业任务 -> 启动 Run -> 项目任务出现并打开详情；
  3. Agent Chat 发送目标 -> 未确认前无 Run -> 确认项目后创建 Run -> 同一会话追加 Run；
  4. 项目任务筛选、Run 控制、证据/报告跳转；
  5. 直接访问旧 `/scope` `/tasks` 路由能重定向到新入口；
- 每页检查：信息层级、组件对齐、状态色非唯一语义、键盘焦点、可访问名称、控制台 0 error、文档级横向溢出为 0；
- 验收证据保存到 `output/playwright/r3/`（桌面/窄屏、中/英、空/有数据状态截图与检查记录）。

## 9. 代码组织与防债务规则

- 新页面放在 `features/projects`、`features/agent-chat`、`features/professional`、`features/project-tasks`；
- API、类型、ContextBar、状态组件、树/上下文/决策面板分别独立模块；
- 不把 R3 页面逻辑塞回 `App.tsx` 或任何单一聚合组件；新增逻辑按 feature/component 职责拆分；
- 旧 `ScopePage` 不再作为新入口后必须删除/清理无用旧模式文案，不能留下“新页面 + 旧 Scope 页面”双轨；
- 新增前端逻辑必须有类型检查、构建/文案/词汇门禁与浏览器验收；不能只凭 JSON 接口返回判定页面成功。

## 验证与审计边界

实现状态、clean gate、Kali 回读和浏览器验收证据只记录在对应审计文件及
`docs/audit/runtime-v3-closure-ledger.md`，不写回设计文档正文。
