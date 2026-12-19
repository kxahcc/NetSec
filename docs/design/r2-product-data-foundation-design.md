# R2 产品数据基础与能力结果投影设计

状态：VERIFIED（D2.1–D2.6 已实现；实现提交 `7b685ab597f98e9226ac2aec18da8490e955a9c9`；
验证结果见 R291）。
权威输入：[`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`r0-design-decisions.md`](r0-design-decisions.md)、
[`r0-implementation-roadmap.md`](r0-implementation-roadmap.md) 及 Runtime V3 contracts。

## 1. 目标与边界

R2 只建设产品数据底座、资源策略、项目级读模型与能力结果归一化，为 R3 前端改造和 R4
领域能力扩展提供稳定 API。R2 不修改 Kernel、Judge、Evaluator、终态结算或 Agent 命令语义，
不增加固定 workflow、命令解析或领域特判。

核心边界：

- Project 身份继续由 `engagement_id` 持久化，R2 对外同时暴露 `project_id`，并强制
  `project_id == engagement_id`；不新建重复 Project 表；
- Run 事件流仍是执行、证据、终态和报告的唯一真相；项目读模型、任务列表、资产/覆盖/发现
  聚合全部是可重建投影；
- WorkSession 只保存产品侧工作上下文与冻结任务版本，不成为第二套执行状态机；
- 资源策略严格按 global installed → project enabled → run selected 收窄；
- 能力结果只从结构化 capability payload 归一化，不从任意自由文本猜测资产；
- R2 不进行页面重做，但所有 API 字段必须能被 R3 页面直接消费并保留来源链。

## 2. D2.1 Project / Engagement / ScopeSnapshot 身份与不可变配置

### 2.1 身份映射

- 持久化主键：`engagement_id`；
- 产品别名：`project_id`，值必须等于 `engagement_id`；
- 旧 `/engagements` API 保留兼容；新增 Runtime V3 产品 API 使用 `/runtime-v3/projects/{project_id}`；
- 所有 WorkSession、Run、资源策略快照、项目读模型都引用同一个 `project_id`，不复制 Project 表。

### 2.2 不可变 ProjectConfigSnapshot

新增 `runtime_v3_project_snapshots`，每次项目配置变化追加一条不可变记录：

- `project_id`、`version`、`config_snapshot_id`；
- `scope_snapshot`（完整 `ScopePolicySnapshot` JSON）与 `scope_sha256`；
- `resource_policy`（`ProjectResourcePolicy` JSON）与 `policy_sha256`；
- `previous_config_snapshot_id`、`created_at`、`actor_id`、`reason`。

规则：

- 新建项目首次读取/启动 Run 时由 `ensure_current()` 以当前 Engagement scope 和默认资源策略生成 v1；
- scope 或 title 改动必须生成新的 `ScopePolicySnapshot.snapshot_id` 与新的配置版本；旧 Run 保留原
  `scope_snapshot_id`/`config_snapshot_id` provenance；
- 旧代码直接修改 Engagement 后，`ensure_current()` 通过 scope 指纹检测并追加新配置版本，保证迁移和
  兼容路径不产生静默漂移；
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
- Agent Chat 与 Professional Task 入口、列表、时间线和 provenance 永不混用。

### 3.2 Run 关联与 AgentInstance 树

新增可重建索引 `runtime_v3_work_session_runs`，只存
`work_session_id/run_id/project_id/source_kind/work_session_version/config_snapshot_id/created_at`，
不存 Run 状态、证据、报告或终态。

Run 的真实关联以冻结在 `TaskSpec.metadata` 的
`project_id/engagement_id/work_session_id/work_session_version/config_snapshot_id` 为准；索引可从
Runtime V3 Store 重建。AgentInstance 树从 Run 事件流中的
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
- Run Report 保留原始 report hash/status/source revision；Project Dossier 是按需生成的汇总视图，
  不覆盖 Run Report；
- Dossier 明确列出已确认 finding、每 Run report、来源 Run 与 projection hash；缺失/失败报告保持
  truthful 状态。

## 6. D2.5 代表性能力结果 Normalizer

统一输出 `NormalizedCapabilityResult`：

- `run_id`、`observation_id`、`capability_id`、`result_kind`、`status`、`observed_at`；
- `assets`：结构化 asset type/value/attributes/confidence；
- `coverage`：surface/subject/state/details；
- `signals`：结构化候选事实（不自动成为 confirmed finding）；
- `delivery`：flag/answer/evaluator/status/submission id/score；
- `evidence_ids`、`artifact_ids`、`truncated`。

首版注册覆盖：

- Recon/OSINT：DNS、reverse DNS、CIDR expansion、TLS/SAN、TCP、nmap XML、OSINT source/entity/correlation；
- Web/API：HTTP response、Browser target、OpenAPI/GraphQL schema、API contract diff；
- Crypto：crypto/rsa/number-theory result 的结构化结论与 artifact provenance；
- Host/AD/Cloud：AD identity flags、Linux baseline、IAM policy、K8s manifest、cloud Terraform；
- CTF/Benchmark：flag candidate、evaluator feedback、Run terminal answer/evaluator verdict。

未知 result kind 不丢失，也不猜测资产：标记为 `unclassified` 并保留 evidence/artifact 引用。

## 7. D2.6 API、版本与无第二真相审计

新增 Runtime V3 产品 API（全部返回显式 `schema_version`）：

- `GET /runtime-v3/projects`、`GET /runtime-v3/projects/{project_id}`；
- `PUT /runtime-v3/projects/{project_id}/resource-policy`；
- `GET/POST /runtime-v3/projects/{project_id}/work-sessions`；
- `GET/PATCH /runtime-v3/work-sessions/{work_session_id}`；
- `POST /runtime-v3/work-sessions/{work_session_id}/runs`；
- `GET /runtime-v3/projects/{project_id}/tasks`；
- `GET /runtime-v3/projects/{project_id}/read-model`；
- `GET /runtime-v3/projects/{project_id}/assets`、`/coverage`、`/findings`、`/reports`、`/dossier`；
- `GET /runtime-v3/work-sessions/{work_session_id}` 返回已冻结版本与关联 Run 摘要。

旧 `/engagements` 与 `/runtime-v3/engagements/{id}/runs` 保持兼容，但新 Run 也写入
project/work-session provenance。所有写接口通过现有 owner/admin 权限校验；项目不存在返回 404，
跨项目 WorkSession 引用返回 400/404，策略外资源请求返回 400。

## 8. 工程与测试合同

- 新模块按职责拆分：models、product store、resource policy、capability result normalizer、
  project read model、product service、product routes；每个模块设置机械行数上限；
- 不在 `kernel.py`、`judge`、`evaluator` 或 `settlement` 增加 R2 分支；
- 单元/合同测试覆盖：
  - 项目配置快照不可变、scope 修改新版本、历史 Run 保留旧 snapshot；
  - WorkSession 两类隔离、professional_task 必须项目、版本追加、run/tree 重建；
  - 资源策略默认值、未知资源拒绝、越权 Run 选择拒绝、Run 冻结 provenance；
  - 五类能力结果归一化、资产去重、coverage 语义、Judge finding 聚合、report/dossier provenance、
    evaluator/flag 交付结果；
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

`RuntimeV3ProductStore` 由 `ProjectConfigStoreMixin` 与 `WorkSessionStoreMixin` 组合，避免单文件聚合继续膨胀。

### 9.2 Runtime 与产品服务

- `runtime_v3_resource_policy.py`：默认策略、global 校验、project 允许集合与 Run 选择收窄；
- `runtime_v3_product_service.py`：项目配置版本、WorkSession、资源策略、Run 启动与关联；
- `runtime_v3_capability_results.py` 及 `runtime_v3_capability_results_{recon,web,security,ctf}.py`：
  分域结构化结果归一化；
- `runtime_v3_project_runtime_views.py`：任务摘要、AgentInstance 树；
- `runtime_v3_project_delivery_projection.py`：交付结果与 Dossier 计算；
- `runtime_v3_project_read_model.py`：项目资产/覆盖/Finding/报告聚合与确定性投影哈希；
- `route_runtime_v3_product.py`：项目、WorkSession、资源策略、任务列表、读模型与结果查询 API。

### 9.3 兼容与迁移

- 旧 Engagement 在首次访问项目 API 或启动 V3 Run 时惰性生成 v1 配置快照，不移除历史事件；
- 旧 `/runtime-v3/engagements/{engagement_id}/runs` 自动复用或创建 `agent_chat` WorkSession，并把
  `project_id/work_session_id/config_snapshot_id` 写入冻结 TaskSpec；
- scope 扩展、项目重命名通过新 `ScopePolicySnapshot.snapshot_id` 和新的配置版本留痕，旧资产按实际值
  在当前 scope 中重新授权，不凭旧 snapshot 标签放行越界资产；
- 旧 Run 没有 WorkSession/config 元数据时仍进入项目读模型，页面以空 session 来源与未知状态展示，
  不编造归属或结论。
