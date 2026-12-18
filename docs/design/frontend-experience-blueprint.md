# NetSec Agent V3 前端体验与可观测界面蓝图（R0 冻结基线）

状态：R0 设计基线已冻结（2026-12-18），配合 `product-blueprint.md` 与
`agent-harness-blueprint.md`；R3/R4 实施前仍需按模块完成页面详细设计、接口契约和浏览器验收。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`07-frontend-run-viewmodel.md`](../runtime-v3-contracts/07-frontend-run-viewmodel.md)

## 1. 体验目标

前端不是协议字段展示器，也不是黑盒聊天窗口；它要让操作员在任何时刻清楚知道：

1. 当前在哪个项目、授权范围是什么；
2. 当前工作会话/专业任务在做什么，到了哪一步；
3. 哪个 AgentInstance 在负责什么，为什么被调度，结果和证据是什么；
4. 如何查看完整任务轨迹、上下文构成、可披露的决策摘要、子 Agent、审批、
   evaluator 反馈、证据和报告；
5. 当前状态是系统真实状态，下一步可以做什么。

核心原则：

- 专业、克制、清晰、可扫描，优先结构化卡片/时间线/层级，不堆未整理长文本；
- 每页一个首要问题和一个主操作，高级配置渐进披露；
- 页面必须能从项目上下文自然导航到任务、子 Agent、证据、报告，且可返回；
- 任何展示都必须有真实数据来源和空/失败/权限/只读状态，禁止空壳卡片和静态假结果；
- 模型私有思维链不直接展示；展示平台定义并允许披露的 plan、decision summary、reflection、
  tool-selection rationale 和 evidence summary，绝不能凭空补写“思考”。

## 2. 视觉与信息层级

### 2.1 基础规范

- 页面采用统一设计 token：字体层级、间距、圆角、边框、阴影和语义色；
- 语义色只表示状态：中性、信息、成功、警告、错误、只读/不可用；不使用颜色单独承载关键信息；
- 页面标题、说明、当前项目条、主操作、筛选栏、内容区、详情抽屉/侧栏保持固定层级；
- 元数据（ID、hash、版本、时间）用次级样式；不把内部 token 当成主要标题；
- 信息密度以“可扫描”为准：卡片和表格必须可换行、可折叠、可钻取，长内容进入抽屉或详情页；
- 中文和英文界面同等完整，不出现裸 key、未翻译文本、英文/中文混杂的内部状态名。

### 2.2 桌面与窄屏

- 桌面：固定主导航 + 当前项目上下文 + 页面主工作区；复杂任务可用列表/详情双栏，
  详情使用右侧面板/抽屉；
- 窄屏（含 390×844）：导航可折叠，主操作保持可见，卡片/表格按优先级堆叠，
  **文档级横向溢出必须为 0**；
- 图表不是唯一入口：资产、覆盖、运行分析等必须有可读表格/标签，图形只作可选补充。

### 2.3 可访问性和交互

- 键盘可操作、焦点可见；按钮/输入/状态有可读标签；
- 运行中、等待、失败、重试、取消等操作即时反馈，不能用无反馈 spinner 掩盖失败；
- 危险/外部可见动作使用明确确认文案，说明目标、范围、副作用和如何恢复；
- SSE/WebSocket 用 cursor 重连；断线显示“最后已知状态 + 重连中/落后”，不伪装实时真相。

## 3. 通用组件与页面壳

### 3.1 全局导航

按产品蓝图分组：执行入口（Agent 对话、专业模式）、项目（项目管理、项目任务、资产与攻击面、
运行分析、报告与证据）、平台资源（MCP 与连接器、技能、知识库）、系统设置。当前项目选择器
在项目相关页面持续可见。

### 3.2 页面头部

包含：标题、单行说明、当前项目/范围（适用时）、真实状态、最多一个主操作和次级操作。
禁止页面顶部同时出现两个争夺注意力的主 CTA。

### 3.3 核心信息组件

| 组件 | 用途 | 关键规则 |
| --- | --- | --- |
| ProjectContextBar | 当前项目、授权范围、运行状态 | 所有项目页共享；切换项目时清理页面草稿 |
| StatusBadge | Run/Agent/Evaluator/Report 真实状态 | 使用后端 enum，不从文字推断 |
| SummaryMetricStrip | 4 个以内真实关键指标 | 每项有 scope/单位；缺 producer 显示“未采集”而非 0 |
| EntityList/Card | 项目、会话、Run、资产 | 标题主信息、状态/来源次信息；操作不挤满卡片 |
| RunCard | 一次运行摘要 | 目标、状态、来源、角色、统计、报告入口；可点击展开 |
| AgentTree | Root/Child AgentInstance 委派树 | Preset/Role、目标、父子关系、状态、预算、证据指针 |
| Timeline | Run/Agent 事件序列 | 摘要优先，展开看 action/observation/artifact/evidence |
| ContextInspector | 上下文构成与健康 | 结构性/摘要/provenance 视图，不展示秘密和隐藏私有推理 |
| DecisionPanel | plan/reflection/decision rationale | 仅展示可披露的结构化摘要、工具选择理由和修正记录 |
| ProofChain | Claim -> Evidence -> Artifact -> Verdict/Finding | 每步可点击到原始证据/artifact；不改变判定 |
| EvaluatorTrace | 提交/官方反馈时间线 | 状态、attempt、opaque submission id、脱敏摘要、官方消息 |
| ArtifactDrawer | 大产物/文本/截图查看 | 分页/截断提示、hash、来源；敏感内容脱敏 |
| StatePanel | empty/loading/error/permission/readonly | 解释原因和下一步，不显示空白或假操作 |

### 3.4 渐进披露

- 页头只放当前核心信息和主操作；
- 授权 RoE、配额、动态高级参数、Adapter、任务包、高级能力包进入明确的折叠区/抽屉；
- 每次展开显示为什么需要它、影响什么；保存后展示真实回读；
- 不用隐藏按钮或含糊文案代替权限拒绝/能力不可用说明。

## 4. Agent 对话体验

### 4.1 对话流

- 以自然语言对话为主，输入区始终可用；
- 消息按时间分为用户、Agent、授权确认、Run/任务卡、审批、Evaluator 反馈、报告卡；
- 工具调用默认折叠为“动作摘要 + 状态 + 产物/证据入口”，不把原始 stdout 大量直接铺在对话中；
- 项目/范围确认卡清楚显示将创建/加入/扩大哪个项目及确切 targets，未经确认不执行；
- 每个 Run 卡可展开到时间线、AgentTree、证据/报告，不离开当前项目上下文；
- 用户可把当前对话/目标带入专业模式，形成独立专业任务草稿，不混合历史。

### 4.2 上下文与思考面板

Agent 对话右侧/可折叠面板提供：

- 当前项目、授权范围、运行状态和预算；
- ContextInspector：已激活工具/Pack、已加载 Skills、最近观察数量、证据/artifact 指针数量和
  上下文使用/缓存摘要；
- DecisionPanel：计划、当前假设、已披露的反思/决策摘要、工具选择理由和纠偏记录；
- 子 Agent 数量、当前活跃实例、待审批/待 evaluator、打开 AgentTree 入口。

不直接展示系统私有思维链或秘密。DecisionPanel 展示的内容必须来自平台结构化 plan/reflection/
decision event，不能由前端编造。

## 5. 专业模式体验

- 顶部是已有项目上下文；无项目时只显示“去项目管理创建/选择”，不提供隐式创建；
- 左侧是专业任务会话列表（独立于 Agent 对话），每项显示 Preset/Role、交付/验收方式、状态、
  最近活动；
- 主区是新建/当前任务：任务目标、起始 Preset/Role、TargetContext（实验靶场/实网环境/竞赛评测）、
  ContinuityMode（单次执行/持续作业）、交付/验证方式、环境、能力包和按需显示的
  Adapter/任务包/提交字段；高级项折叠；
- 启动后主区切换为专业任务追踪：AgentTree、Run 时间线、Evidence、DecisionPanel、
  EvaluatorTrace、Artifacts 和 Report；
- 提交/evaluator 反馈用稳定时间线和状态标签展示；待定/拒绝/未知/不可达均真实显示，不能伪装成功。

## 6. 项目管理与项目任务体验

### 6.1 项目管理

- 顶部为主操作“创建项目”和当前项目摘要；项目列表支持搜索/排序/更多菜单；
- 创建/编辑项目采用抽屉/分步表单：必填项目名+授权目标；RoE/配额/资源策略按需展开，
  提供基础可用的默认支撑能力画像；
- 资源启用矩阵以全局目录为来源，显示 enabled/disabled、来源和风险，不允许制造不存在的资源；
- 项目概览显示范围、RoE 摘要、资源、累计 Assets/Findings/Reports、最近活动。

### 6.2 项目任务

- 固定项目上下文；按来源（Agent 对话/专业模式）、状态、任务类型、验证方式筛选；
- Run 列表与详情双栏：详情包含概览、AgentTree、时间线、审批、证据、Evaluator、Artifacts、Report；
- 对 `continuity_mode=sustained` 的 Sustained Operation 增加独立状态区：总体状态、最近/下一次 Run、
  时间窗/调度、总预算、最近 checkpoint、waiting/blocked 原因和自动续跑策略；每个 Run 仍从属于
  该持续作业并可在列表中展开；
- 暂停/恢复/取消/审批操作带真实状态和失败恢复提示；
- 可从 Run 返回源会话/专业任务，保持项目与来源关系。

## 7. 结果与分析页面体验

### 7.1 资产与攻击面

- 默认是项目累计的分组列表/表格（host/service/endpoint/resource）；顶部可按 Run、来源、状态筛选；
- 覆盖状态明确区分 authorized-unobserved / unreachable / observed / verified / excluded；
- 每个资产打开详情，显示来源 Run、First/Last Seen、观测摘要、证据/Artifact、相关 Finding；
- 资产关系图是可选视图，不能替代列表/表格；没有结构化资产结果时明确显示未采集，
  不能从任意字符串画虚构图；
- 对未观测/不可达与已排除采用不同语义，禁止把“无数据”表达成“安全”。

### 7.2 运行分析

- 顶部选择项目和 Run；核心 KPI 限定为真实指标（轮次、工具调用、token/cache/cost、耗时、
  契约错误、重复动作、证据产出、终态原因）；
- 异常卡片只在规则/数据存在时出现，说明“哪个指标、基线、偏差和可能原因”；
- 图表使用真实时间序列/metrics，附表格/数值；没有 producer 时显示“未采集”；
- 可从异常下钻到对应 AgentInstance/步骤/工具/证据，不把分析页变成不可追溯的聚合数字。

### 7.3 报告与证据

- 顶部有“项目报告”和“单次 Run 报告”两个明确视图，不混用累计与单次口径；
- 项目报告展示范围、已确认发现、证据覆盖、来源 Run、已知缺口和生成时间；
- Run 报告展示不可变报告内容、报告状态/版本/hash、source event/evidence lineage 和下载入口；
- Finding detail 用 ProofChain 布局展示 Claim/Evidence/Verdict/Artifact；任何未验证 candidate
  必须放在单独区域，不得伪装成 confirmed finding；
- 外部提交/官方判定可跳到 EvaluatorTrace；报告缺少来源或未 final 时显示真实状态。

## 8. 全局资源与设置页面

### 8.1 MCP 与连接器

- 全局目录为主，按健康状态/启用状态/风险分组；不显示原始 secret；
- 每项展示来源、协议、工具 schema/版本、健康、最近使用和影响的项目；
- 探测/readback 失败作为真实错误/不可用状态显示，不把“添加成功”当成“可执行”。

### 8.2 技能与知识库

- 全局目录展示领域、版本、来源、成熟/可用状态和适用范围；
- Skill/知识详情按需展开，项目页面只显示“项目启用子集”，不复制成两套目录；
- 项目启用/禁用动作明确影响哪些未来 Run，不修改历史证据。

### 8.3 系统设置

- 只放全局模型、环境、工具、存储、网络、凭据和健康设置；
- 每个设置项显示当前生效值、来源、校验/回读结果和消费者；
- 删除无用旧 V2 面板/开关，不留下空摆设；危险设置需要明确确认与回滚/说明。

## 9. 多 Agent、上下文和“思考”可视化的边界

这是成熟 Agent 系统必须具备的展示能力，同时必须遵守边界：

### 9.1 AgentTree

- 节点显示 AgentInstance ID、Preset、Role、EffectiveProfile 版本/hash、目标、状态、
  parent/child、预算消耗、返回摘要和证据指针；
- 支持展开子节点、选择节点查看它自己的 Timeline/Context/Evidence；
- 根 Agent 只展示子实例的结构化回执，不把子实例全部原始 stdout 平铺到根上；
- 用户可以在有权限时打开 Artifact/Evidence 详情；默认对原始大输出折叠/分页。

### 9.2 ContextInspector

- 展示上下文构成：稳定前缀版本/hash、已激活工具/Pack、已加载 Skills、最近观察数量、
  Evidence/Artifact 指针数量、Memory 记录、cache/token/上下文水位；
- 可以查看用于诊断的摘要/指针，不把密钥、秘密或不可安全披露的内部字段送到浏览器；
- 若展示 Prompt/系统配置摘要，使用操作员可读的段落和版本/来源，不提供普通用户编辑入口。

### 9.3 DecisionPanel（“思考/反思”）

- 展示平台产生的 `plan`、`reflection`、`decision summary`、工具选择理由、观察后的纠偏和
  未决问题；
- 不冒充/泄露模型私有 chain-of-thought；没有结构化事件就明说“暂无决策摘要”，不能编造；
- 每条决策卡可关联当时动作、观察、证据指针或审批，方便复核“为什么这么做”。

### 9.4 实时与恢复查看

- Run/AgentTree/时间线支持实时流，断线后恢复 cursor，显示“最后更新时间/是否落后”；
- provider/network/evaluator waiting 状态以持久化等待卡展示原因、退避和下一步；
- 用户可暂停/恢复/取消，但这些控制只改变平台真实状态，不通过前端猜测终态。

## 10. 页面状态与错误体验

每个模块必须有统一状态组件和测试：

- **No project**：说明需要先创建/选择项目，并提供唯一正确入口；
- **Empty**：解释什么尚未产生、为何、下一步怎么开始；不能用空白或假示例数据；
- **Loading**：骨架保持布局，不显示虚假的 0 指标；
- **Running/Queued**：展示当前 Agent/Run 和可执行的暂停/取消/等待；
- **Waiting/Pending**：显示等待对象（provider/evaluator/approval）、原因、最近心跳和是否可恢复；
- **Partial**：显示已完成的证据/结果与未决项，不能伪装成功；
- **Failed/Blocked**：可读错误摘要、标准化错误类型、重试/恢复条件；
- **Permission/Scope denied**：精确显示被拒目标/动作和授权边界，不鼓励绕过；
- **Read-only/Offline**：控制可用性真实反映 API 状态。

任何失败都不能只显示裸 exception；需要将标准化错误类型、操作员说明和安全详情分层展示，
详细 trace 保留为可展开技术信息。

## 11. 数据与组件验收规则

前端渲染任何字段前必须满足：

```text
UI 元素 -> 产品读模型字段 -> API -> Runtime/能力结果 producer -> fixture/test
```

- 没有 producer 的结果不显示，或显示明确“未采集/不可用”；
- 不在前端推断 Finding、Verdict、Evaluator 成功、资产身份或项目累计值；
- 不从模型文字生成状态徽章；状态只来自后端 enum；
- 不展示裸内部 ID / obligation / debt / settlement / repair shape / 模型合同 JSON；
- 任何列表/卡片必须有空、加载、失败、权限、只读状态，并有桌面与 390×844 行为；
- 每个页面主操作、导航、项目切换、实时更新和恢复必须有真实 API/浏览器测试；
- 视觉验收不能被 JSON/接口返回替代：必须检查信息层级、密度、对齐、溢出、可读性和交互反馈。

## 12. 实施阶段与模块

对应路线：

- **R3**：设计 token/页面壳、导航与项目上下文、Agent 对话、专业模式、项目管理、项目任务；
- **R4**：资产与覆盖、运行分析、报告与证据、MCP、Skills、Knowledge、系统设置；
- 每个页面在实现前补充模块级详细设计：布局线框/字段、组件状态、API、producer、真实/空/错误示例、
  桌面/窄屏与浏览器验收。

本文件是体验/结构设计，不替代模块级 UI 规格，也不改变 Runtime V3 或产品权威文档。
