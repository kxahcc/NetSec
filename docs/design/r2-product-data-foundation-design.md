# R2 产品数据基础与能力结果投影设计

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

## 1. 目标与边界

R2 只建设产品数据底座、资源策略、项目级读模型与能力结果归一化，为 R3 前端改造和 R4
领域能力扩展提供稳定 API。R2 不修改 Kernel、Judge、Evaluator、终态结算或 Agent 命令语义，
不增加固定 workflow、命令解析或领域特判。

核心边界：

- Project 身份统一由 `project_id` 持久化；V3 产品库不再保留 `engagement_id` 别名列或旧
  `/engagements` 兼容路由；
- Run 事件流仍是执行、证据、终态和报告的唯一真相；项目读模型、任务列表、资产/覆盖/发现
  聚合全部是可重建投影；
- WorkSession 只保存产品侧工作上下文与冻结任务版本，不成为第二套执行状态机；
- 资源策略严格按 global installed → project enabled → run selected 收窄；
- 能力结果只从结构化 capability payload 归一化，不从任意自由文本猜测资产；
- R2 不进行页面重做，但所有 API 字段必须能被 R3 页面直接消费并保留来源链。

## 2. D2.1 Project / ProjectScopeSnapshot 身份与不可变配置

### 2.1 身份映射

- 唯一持久化主键与公共身份：`project_id`；
- Runtime V3 产品 API 使用 `/runtime-v3/projects/{project_id}`；V2 `/engagements` 路由已物理删除；
- 所有 WorkSession、Run、资源策略快照、项目读模型都引用同一个 `project_id`，不再存在第二套 Project 身份。

### 2.2 不可变 ProjectConfigSnapshot

新增 `runtime_v3_project_snapshots`，每次项目配置变化追加一条不可变记录：

- `project_id`、`version`、`config_snapshot_id`；
- `scope_snapshot`（完整 `ScopePolicySnapshot` JSON）；
- `resource_policy`（`ProjectResourcePolicy` JSON）与 `policy_sha256`；
- `previous_config_snapshot_id`、`created_at`、`actor_id`、`reason`。

规则：

- 新建项目首次读取/启动 Run 时由 `ensure_current()` 以项目 scope 和默认资源策略生成 v1；
- scope 或 title 改动必须生成新的 `ScopePolicySnapshot.snapshot_id` 与新的配置版本；旧 Run 保留原
  `scope_snapshot_id`/`config_snapshot_id` provenance；
- 所有 scope、title、RoE 和资源策略修改都经过项目操作服务追加新配置版本，不允许旁路写库；
- 产品 API 原生支持 `POST /runtime-v3/projects`、`PATCH /runtime-v3/projects/{project_id}` 与
  `POST /runtime-v3/projects/{project_id}/scope-roots`；创建/扩域的目标根先经过 canonical
  domain/URL/CIDR/ASN 校验与规范化，非法或截断目标 fail-closed，重复输入与重复同名/同 scope
  更新不制造无意义版本；
- 资产批准绑定原审批 snapshot，但 Run 授权以当前 scope 对实际资产值重新求值；scope 收窄时越界
  资产被拒绝，scope 扩大时已批准且仍在范围内的资产继续有效，不要求伪造新审批。

## 3. D2.2 WorkSession 与 Run / AgentInstance 树

### 3.1 WorkSession

新增 `runtime_v3_work_sessions` 与不可变 `runtime_v3_work_session_versions`：

- `kind` 仅允许 `agent_chat` / `professional_task`；
- `professional_task` 必须绑定已有 `project_id`，不能创建项目；必须有 `objective` 与结构化
  `delivery_contract`；
- `agent_chat` 可暂不绑定项目，但首次启动 Run 前必须解析到有效项目；
- 标题、目标、交付合同或执行配置的编辑追加新版本，不重写历史版本；
- WorkSessionVersion 同时冻结当时的 `config_snapshot_id`；未绑定项目的 `agent_chat` 首次确认项目时
  追加新版本并绑定当前项目配置快照；
- Agent Chat 与 Professional Task 入口、列表、时间线和 provenance 永不混用。

### 3.2 Run 关联与 AgentInstance 树

新增可重建索引 `runtime_v3_work_session_runs`，只存
`work_session_id/run_id/project_id/source_kind/work_session_version/config_snapshot_id/created_at`，
不存 Run 状态、证据、报告或终态。

Run 的真实关联以冻结在 `TaskSpec.metadata` 的
`project_id/work_session_id/work_session_version/config_snapshot_id` 为准；索引可从
Runtime V3 Store 重建：应用启动时执行一次 reconciliation，运行期作为 maintenance callback 修复漂移；
旧/错/缺失 link 不会成为权威。`continuity_mode=sustained` 的 WorkSession Run 通过同一
Sustained Operation 协调器启动并返回 `operation_id`，初始有界 Run 在创建 Operation 前先做请求
preflight，非法请求不会留下无法启动的孤儿 Operation。AgentInstance 树从 Run 事件流中的
`agent_instance.started/completed/paused/cancelled` 与 TaskSpec root binding 投影，不建第二张树表。

## 4. D2.3 ProjectResourcePolicy

### 4.1 Schema

`ProjectResourcePolicy` 包含五类资源选择器：

- `capability_packs`
- `environment_profiles`
- `skills`
- `mcp_connectors`
- `knowledge_collections`

每个 `ResourceSelection` 为：

- `mode = allowlist` + 非空 `ids`：显式允许列表；
- `mode = all_installed`：允许当前及未来全部全局已安装/已批准资源（仅限非外部核心资源；
  默认项目策略不采用此模式）；
- `mode = none`：全部禁用。

默认项目策略采取“基础能力可用 + 外部资源显式确认”：

- `capability_packs`：项目创建时冻结当前 `runtime-v3.defaults.yaml` 的默认 pack 列表；
- `environment_profiles`：项目创建时冻结当前已安装环境 profile 列表；
- `skills`、`mcp_connectors`、`knowledge_collections`：空 allowlist，需项目显式启用；
- 角色自带的基础方法论不会因外部 Skill 未启用而消失。

### 4.2 收窄与冲突规则

1. Global installed/approved 是硬上限；项目不能引用不存在的资源；
2. Project policy 只能选择 global 已安装资源的子集；保存时校验；
3. Run 显式请求的 pack/profile 必须落在 project policy 内，否则 400 fail-closed，不静默降级；
4. Run 未显式请求时，平台从 project policy ∩ environment allowed packs ∩ global defaults 中解析默认值；
5. Run 冻结 `config_snapshot_id`、`policy_sha256`、最终 `capability_packs`、`environment_profile` 到
   TaskSpec.metadata；后续项目修改不影响已有 Run；
6. 外部 MCP/知识源/高扩展能力进入项目必须显式编辑策略，模型不能自行扩大。

### 4.3 Runtime 硬执行边界

ProjectResourcePolicy 不只存在于 API 校验层，而是冻结到每个 Run 的 TaskSpec metadata 并进入
Runtime 生产装配：

- `capability_packs_explicit=true` 的显式空集合不再回退默认 pack；项目策略、环境 `allowed_packs`
  与全局 installed 三者求交集后作为 `CapabilityPackRegistry.allowed_pack_ids` 硬上限；
- `capability.search` 只能在策略允许集合内搜索、激活与停用；被策略阻止或整体禁用时返回明确的
  `capability_policy_blocked` / `capability_policy_disabled` observation，而不是伪装成未安装；
- MCP 工具按 `project_allowed_mcp_connector_ids` 过滤；Skill 的加载、激活与搜索按
  `project_allowed_skill_ids` 过滤，项目禁用外部 Skill 时返回 `skill_policy_disabled`；
- 子 AgentInstance 继承父 Run 冻结的 `config_snapshot_id`、环境与四类资源 allowlist，继续使用同一
  收窄后的 ToolRuntime；已持久化 Run 的策略字段在恢复时参与 identity 校验，任何扩大尝试被拒绝；
- `knowledge_collections` 在 R2 冻结为项目/配置 provenance；当前 Runtime V3 没有知识源消费
  capability，因此不存在绕过该策略的隐式知识调用路径。

## 5. D2.4 项目读模型

### 5.1 构建方式

采用按需重建，不建立独立执行/判定表：

- 输入：ProjectConfigSnapshot + Project 名下全部 Runtime V3 Run 的 TaskSpec、events 与 RunViewModel；
- 输出：`ProjectReadModel`，含资产、覆盖、已确认 Finding、Run Report 摘要、交付结果、任务摘要；
- 相同事件快照重复构建必须得到相同 canonical JSON 与 `projection_sha256`；
- 大数据量时可按 run/分页查询；后续如需缓存只能是可丢弃、可重建投影，不成为真相。

### 5.2 资产与覆盖

- 资产只来自 capability normalizer 的结构化输出，并保留
  `capability_id/run_id/observation_id/evidence_id/artifact_id`；
- `asset_key` 为 `(asset_type, canonical_value)` 确定性哈希，跨 Run 去重但仍保留每个 Run 的来源；
- 不从任意 `evidence.target` 或模型 prose 自动推断资产；
- Coverage 区分 `observed` / `observed_negative` / `unknown` / `blocked` / `unavailable`；
- 没有观测记录即未收集（unknown），永远不能显示成“未发现漏洞”。

### 5.3 Finding 与 Report

- Project Finding 只来自 Runtime V3 中经过 Judge accepted 的 `FindingView`，聚合时只做跨 Run 展示
  分组，不重新评级、不改变 verdict/evidence；
- Run Report 的内部技术对象保留原始 report hash/status/source revision；面向用户的 Run Report
  与 Project Dossier 是独立交付文档，使用稳定归档路径
  `reports/<semantic-report-name>.<language>.md`（从用户可读标题生成，不含 project/run ID）；
  原始 `ReportView.markdown` 只存在于技术导出/审计 API，不渲染为产品报告页面；
- 用户报告按任务域选择结构模板（CTF WP、漏洞/渗透评估、逆向/取证/密码、Recon/OSINT、通用分析），
  由 workspace `reports/<slug>.{zh-CN,en-US}.md` 的模型整理正文与平台确定性的已验证结果/
  验证状态/限制信息组合生成。报告正文不得含平台实体 ID、hash、工作区绝对路径、原始 stdout/
  bytes 或内部 runner/枚举术语；技术数据只进 JSON/技术导出；
- 主报告与证据摘要只呈现规范化、可读且有界的内容。原始 stdout、Python bytes 表示、编码块与
  全量技术标识进入受控 artifact 下载或技术 JSON 导出，不直接铺进面向用户的正文或卡片；
- 只有 evaluator 明确 accepted 且终态 `status=succeeded` 的交付结果才可成为“已验证结果”；
  该结果在运行摘要、确认发现上下文和双语文档中显示原值；内部 sequence、提交 ID 与 SHA-256
  仅留在 typed projection 与技术 JSON 导出，不在 UI 主视图展示。Judge accepted 与
  evaluator accepted 保持两个独立事实；
- 报告中的风险评级和修复建议只来自已验证的记录或模型整理正文；无法确定时必须写明未记录，
  不得由确定性排版层编造。Dossier 用用户可理解的 Run 标题/目标（而不是裸 run_id）标识来源，
  缺失/失败报告保持 truthful 状态。

## 6. D2.5 代表性能力结果 Normalizer

统一输出 `NormalizedCapabilityResult`：

- `run_id`、`observation_id`、`capability_id`、`result_kind`、`status`、`observed_at`；
- provenance：`project_id`、`work_session_id`、`provider`、`capability_version`、`action_id`、
  `duration_ms`、`environment_id`、`environment_kind`、`target`、`redaction_state`；provider 与版本
  由实际成功的 Capability provider 写入，`action_id`/`duration_ms` 优先从同一 Run 的
  `tool.started` → `tool.completed/failed` 事件计算，环境来自冻结的 TaskSpec；
- `assets`：结构化 asset type/value/attributes/confidence；
- `coverage`：surface/subject/state/details；
- `signals`：结构化候选事实（不自动成为 confirmed finding）；
- `delivery`：flag/answer/evaluator/status/submission id/score；
- `evidence_ids`、`artifact_ids`、`truncated`。

脱敏边界：`target` 去除 URL userinfo/query/fragment；HTTP body/header、原始 secret、RSA 因子/模数/
私钥、数论原始大整数结果与 flag 候选原文不进入项目读模型。RSA 输出结构化 valid-candidate、
semiprime、factorization method/completed/count、modulus bits 与 exponent checks；数论输出 operation、
input/result counts、bit length 与结果 hash；flag candidate 只保留 hash、length、offset 与
pattern hash，且保持 `unverified`。

首版注册覆盖：

- Recon/OSINT：DNS、reverse DNS、CIDR expansion、TLS/SAN、TCP、nmap XML、OSINT source/entity/correlation；
- Web/API：HTTP response、Browser target、OpenAPI/GraphQL schema、API contract diff；
- Crypto：crypto/rsa/number-theory result 的结构化结论与 artifact provenance；
- Host/AD/Cloud：AD identity flags、Linux baseline、IAM policy、K8s manifest、cloud Terraform；
- CTF/Benchmark：flag candidate、evaluator feedback、Run terminal answer/evaluator verdict。

未知 result kind 不丢失，也不猜测资产：标记为 `unclassified` 并保留 evidence/artifact 引用。

## 7. D2.6 API、版本与无第二真相审计

新增 Runtime V3 产品 API（全部返回显式 `schema_version`）：

- `GET/POST /runtime-v3/projects`、`GET/PATCH /runtime-v3/projects/{project_id}`；
- `GET /runtime-v3/projects/{project_id}/config-snapshots`；
- `POST /runtime-v3/projects/{project_id}/scope-roots`；
- `PUT /runtime-v3/projects/{project_id}/resource-policy`；
- `GET/POST /runtime-v3/projects/{project_id}/work-sessions`；
- `GET /runtime-v3/work-sessions`（全局/按 project/kind 过滤，并按 owner 可见性收敛）；
- `GET/PATCH /runtime-v3/work-sessions/{work_session_id}`；
- `POST /runtime-v3/work-sessions/{work_session_id}/runs`；
- `GET /runtime-v3/projects/{project_id}/tasks`；
- `GET /runtime-v3/projects/{project_id}/read-model`；
- `GET /runtime-v3/projects/{project_id}/assets`、`/coverage`、`/findings`、`/reports`、`/dossier`、
  `/capability-results`；
- `GET /runtime-v3/runs/{run_id}/agent-tree`；
- `GET /runtime-v3/work-sessions/{work_session_id}` 返回已冻结版本与关联 Run 摘要。

以上 `/runtime-v3/projects` 与 `/runtime-v3/work-sessions` API 是唯一产品写入口；旧
`/engagements` 与 `/runtime-v3/engagements/{id}/runs` 已退场。所有写接口都写入
project/work-session provenance，并通过 owner/admin 权限校验；项目不存在返回 404，
跨项目 WorkSession 引用返回 400/404，策略外资源请求返回 400。

## 8. 工程与测试合同

- 新模块按职责拆分：models、product store、resource policy、capability result normalizer、
  project read model、product service、product routes；每个模块设置机械行数上限；
- 不在 `kernel.py`、`judge`、`evaluator` 或 `settlement` 增加 R2 分支；
- 单元/合同测试覆盖：
  - 项目配置快照不可变、scope 修改新版本、历史 Run 保留旧 snapshot；
  - 项目原生创建/重命名、规范目标校验、非法 scope 扩域拒绝、幂等更新；
  - WorkSession 两类隔离、professional_task 必须项目、未绑定会话绑定追加版本、版本冻结
    config_snapshot_id、run link 启动重建与漂移修复、run/tree 重建；
  - 资源策略默认值、未知资源拒绝、越权 Run 选择拒绝、显式空集合不回退默认、环境交集、
    production bundle 的 MCP/Skill/动态 search 过滤、子 Agent 继承、持久化 Run 扩大策略拒绝；
  - sustained WorkSession Run 启动真实 Operation、非法请求在 Operation 创建前失败；
  - 五类能力结果归一化、资产去重、coverage 语义、Judge finding 聚合、report/dossier provenance、
    evaluator/flag 交付结果、执行 provenance 字段、RSA/数论结构化与秘密不泄漏；
  - API 权限、版本字段、分页/筛选、无第二真相重建一致性；
- 进入 R3 前必须在 clean commit 上通过受影响 Runtime V3 回归、全量 unit、guard 与 deterministic replay；
  不以 live run 调试 R2。

## 9. 实现落地映射

### 9.1 持久化

产品元数据与 Runtime V3 共用同一轻量 SQLite 数据库文件，但使用独立表，不污染事件表：

- `runtime_v3_project_snapshots`：不可变 ProjectConfigSnapshot（ScopeSnapshot、资源策略、哈希、版本、actor/reason）；
- `runtime_v3_work_sessions`：WorkSession 当前头；
- `runtime_v3_work_session_versions`：WorkSession 不可变版本；
- `runtime_v3_work_session_runs`：可重建 run 索引，只保存归属与冻结版本，不保存状态/证据/报告。

`RuntimeV3ProductStore` 由 `ProjectConfigStoreMixin` 与 `WorkSessionStoreMixin` 组合；
`runtime_v3_product_schema.py` 单独持有当前 schema version 与未知/退役版本 fail-closed 逻辑；
V2 `engagement_id` 列迁移和旧 schema 修复已经删除，旧数据库必须显式退出而不是被自动兼容。

### 9.2 Runtime 与产品服务

- `runtime_v3_resource_inventory.py` / `runtime_v3_run_resource_resolution.py`：默认策略、global 校验、
  project 允许集合与 Run 选择收窄；职责直接分属这两个模块，不设兼容 facade；
- `runtime_v3_project_operations.py`：项目创建/重命名/scope/配置快照/资源策略；
  `runtime_v3_product_service.py`：WorkSession、Run 启动与产品读服务；
- `runtime_v3_product_scope.py`：资产与目标 scope 授权解析；`runtime_v3_app_integration.py` 只做装配；
- `runtime_v3_capability_results.py` 及 `runtime_v3_capability_results_{recon,web,security,crypto,ctf}.py`：
  分域结构化结果归一化；
- `runtime_v3_project_runtime_views.py`：任务摘要、AgentInstance 树；
- `runtime_v3_project_delivery_projection.py`：交付结果与 Dossier 计算；
- `runtime_v3_project_capability_projection.py`：事件流 → capability result 的 provenance 提取；
- `runtime_v3_project_read_model.py`：项目资产/覆盖/Finding/报告聚合与确定性投影哈希；
- `route_runtime_v3_product.py` + `route_runtime_v3_product_reads.py`：项目/会话/命令路由与
  读模型/结果查询路由分离；两者共享同一 included router，不改变路由表面。

### 9.3 身份迁移与退场

- Runtime V3 产品库使用 `project_id` 单一身份；旧 schema v1 的 `engagement_id` 列由显式前向迁移
  删除，迁移只处理持久化兼容，不在运行时代码保留别名分支；
- 旧 `/runtime-v3/engagements/{engagement_id}/runs` 与旧 `/engagements` 兼容路由已经物理退场；
  Run 创建统一经过 `/runtime-v3/work-sessions/{work_session_id}/runs`，并把
  `project_id/work_session_id/config_snapshot_id` 写入冻结 TaskSpec；
- scope 扩展、项目重命名通过新 `ScopePolicySnapshot.snapshot_id` 和新的配置版本留痕，旧资产按实际值
  在当前 scope 中重新授权，不凭旧 snapshot 标签放行越界资产；
- 旧 Run 没有 WorkSession/config 元数据时仍进入项目读模型，页面以空 session 来源与未知状态展示，
  不编造归属或结论。
- `runtime_v3_product_schema` 记录产品库版本；没有该表的旧 R2 SQLite 文件首次启动时补建 schema
  记录与缺失的 `config_snapshot_id` 列；未知未来版本 fail-closed；初始化使用 `BEGIN IMMEDIATE`
  避免多进程启动竞态。

## 10. 验证与审计边界

R2 的复核发现、修复提交、门禁结果和 Kali 回读只记录在
`docs/audit/runtime-v3-closure-ledger.md` 与对应阶段审计文件，不写回本设计。
