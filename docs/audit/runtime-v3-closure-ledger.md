# Runtime V3 Closure Ledger

本台账只记录 Runtime V3 的当前阶段收口状态与可复核证据。V2 runtime、worker、
workflow、历史 oracle、旧台账与旧门禁已经退出当前 V3 分支，保留在旧分支或本机
`ref/docs-archive/v2/` 中。

本轮 R3.6 收口的最终代码/测试提交：
`a60e7f6f8768c256b4533c574154376f1c881c8b`。R3.6 的 Web Intelligence 服务边界与
Knowledge 默认 BM25 检索主提交为 `74aeae0110942081f5a2affaa09dcc1c70ef8036`，最终
提交 `a60e7f6f8` 修复了设置页 7 个 Knowledge 页签在 1440px 下的可见性。R3.5 的仓库
蓝图、依赖边界和 V2 退场结果继续有效。

## 阶段状态

| 阶段 | 范围 | 权威设计 | 验收状态 |
| --- | --- | --- | --- |
| R0 | Preset × Role、AgentInstance/委派、能力披露、上下文/记忆、多环境模型与路线图 | `docs/design/agent-harness-blueprint.md`、`r0-design-decisions.md`、`r0-implementation-roadmap.md` | 已确认 |
| R1 | Runtime V3 Kernel、Harness、工具运行时、上下文压缩、四层记忆、竞赛/持续运行、指标与 golden/fault 门 | `docs/runtime-v3-contracts/12-21`、`docs/design/h-m*` | 已收口 |
| R2 | 产品数据基础：Project、不可变配置快照、WorkSession、资源策略、能力结果归一化与项目读模型 | `docs/design/r2-product-data-foundation-design.md` | 已收口 |
| R3 | 统一产品工作台：项目管理、专业模式、项目任务、Agent Chat、EvaluatorTrace、AgentTree | `docs/design/r3-product-workbench-design.md` | 已收口 |
| R3.5 | 项目级仓库、依赖边界、V2 退场、测试/门禁归位、V3 兼容债务清除 | `docs/design/repository-architecture.md` | **已收口（代码与本机形态）** |
| R3.6 | 恢复 V3 Web Intelligence 服务边界；Knowledge 默认 BM25 + SQL graph；Hybrid 显式启用；设置页与部署接入 | `docs/design/r3.6-web-intel-and-knowledge-retrieval.md` | **已收口** |

R4-R5 不在本次仓库清理收口声明内；不会用本次验收替代后续能力扩展与成熟化门禁。

## R3.5 已完成基线

### 仓库与依赖边界

- `agent/` 是唯一 Runtime V3 Kernel/Harness 实现，按 `kernel/`、`harness/`、`runtime/`、
  `providers/`、`tools/`、`verification/` 分层；`agent/` 不导入 FastAPI、控制面存储、
  服务层或前端代码。
- `services/` 只承担平台业务和外围服务：`control_plane/` 负责 Project、WorkSession、
  授权、设置与读模型，`execution/` 负责环境档位与 adapter 选择，`knowledge/`、`skills/`、
  `cli/` 各自保持独立边界。
- `packages/contracts/` 仅保留 Runtime V3 合同；`apps/web/` 只消费产品 API 与
  Runtime V3 ViewModel。
- `skills/` 是外部 V3 Skill 语料，不属于 V2 仓库债务，本轮未改动。

### V2 与旧兼容路径物理退场

- 删除 V2 runtime、worker、workflow、control-plane 兼容模块、V2 configs、历史 oracle、
  closure/history gate、旧 `engagements` 路由、旧 V2 测试与 fixture。
- 删除 `RuntimeVersion.V2` / `RuntimeSelection`、旧角色 `role_aliases`、模型角色覆盖迁移、
  `engagement_id` 产品列迁移、旧单数 `model_binding` 回退、旧记忆 schema 迁移，以及
  domain/resource compatibility facade。
- 旧产品 schema 现在 fail closed，不再自动迁移；当前产品 schema 为
  `netsec.runtime_v3_product_schema/3`，项目表只有 `project_id`。
- 新旧角色一律按 canonical V3 目录校验；旧 8 个流水线角色、旧合并 Role 与退役 profile
  直接拒绝，不做隐式兼容。
- Knowledge 服务 schema/User-Agent 与鉴权模块中的 V2/legacy 命名已清除；`/app/` 设置页
  最后一条用户可见 engagement 文案已改为“该项目”。

### 测试与门禁资产归位

- `docs/gates/` 已删除；阶段验收 JSON 移至 `tests/fixtures/runtime-v3/phase3-acceptance.json`。
- 验收采集与外部 oracle 工具从 `scripts/` 移至 `tests/tools/`；`scripts/` 只保留产品/运维
  入口。
- 门禁工具、清单、fixture 和预算基线分别位于 `tests/gates/`、`tests/tools/`、
  `tests/fixtures/runtime-v3/`、`tests/unit/`、`tests/guard/`。
- `tests/gates/runtime_v3_fast_gate.py` 的映射已移除已退役路径，并覆盖 auth、Knowledge 与
  tests/tools 变更。

## R3.6 本轮实际完成项

### Web Intelligence 服务边界

- 恢复 `services/web_intel/netsec_web_intel_service/`，提供 canonical host/URL/IP/CIDR/ASN
  规范化，以及 Recon、DNS、TLS、Nmap、OSINT、HTTP、Browser、Session、OpenAPI、GraphQL、
  gRPC、AsyncAPI 结果归一化。
- 该服务是 Runtime V3 的领域解析与结果归一化服务，不包含固定探测流水线、模型循环或
  workflow。旧 V2 `services/web_intel/netsec_web_intel_agent/` 没有恢复。
- 跨服务结果合同迁入 `packages/contracts/netsec_runtime_v3_contracts/capability_results.py`；
  控制面删除重复的 capability result common/models/recon/web 实现，并通过合同消费结果。
- `pyproject.toml`、测试加载路径、Kali 启动脚本和部署打包清单均已包含 `netsec_web_intel_service`。

### Knowledge 默认 BM25 策略

- 默认配置为 `retrieval.strategy=bm25`、`graph_expansion_enabled=true`、
  `embedding.provider=disabled`、`reranker.provider=disabled`、
  `search_index.provider=disabled`、`knowledge_graph.provider=sql`。
- BM25 路径使用 SQLite/SQL 本地 BM25 与元数据召回，不实例化 embedding provider，不调用
  重排模型、OpenSearch 或模型 query rewrite/graph extraction planner；SQL graph 扩展在查询
  命中已发布实体/关系时启用。
- `hybrid` 仅在显式配置并启用后使用语义、外部索引、重排模型等已有通道，不会在默认路径
  隐式启用。Knowledge 引用与长期 Memory 仍保持各自真相，不能替代目标 evidence 或 Judge。
- 设置页新增“检索策略”，可配置 BM25/Hybrid 与图谱扩展，并展示语义/向量、重排、外部全文
  检索和图谱扩展的实际运行状态；运行配置 API 暴露 saved/active 差异与重启要求。

### 设置页与部署

- `apps/web` 的“数据 / RAG”设置包含 7 个可见页签：数据库、检索策略、Embedding / RAG、
  向量索引与重排、全文检索、知识图谱、对象存储。页签使用紧凑尺寸，不再在 1440px 下折叠。
- 默认模型路线保持 `deepseek_official / deepseek-flash`，本轮没有切换模型供应商。
- `skills/` 与 `knowledge/` 是外部能力源，本轮没有清理或误删；`skills/` 未改动。

## 回归基数变更说明

V2 runtime、worker、workflow、config、history 与 gate 测试已经从 V3 分支物理删除，因此
`tests/fixtures/runtime-v3/regression-baseline.json` 的下限改为 V3-only 套件基线：
unit 1066、guard 42、R1 304、golden/fault 19。该变更只针对已退场的 V2 测试类别，
没有删除或弱化 V3 capability、上下文、缓存、证据绑定、恢复或 golden/fault oracle；
这些独立门槛仍分别由 `capability-baseline.json`、`metrics-baseline.json` 和 R1 gate 执行。
当前干净提交上实际 unit 为 1079 passed / 2 skipped，高于该下限。

## 本地最终验证

在干净提交 `a60e7f6f8` 上执行：

- `python tests/gates/release_regression_gate.py --output .tmp/release-regression-a60e7f6f8.json`
  - `passed=true`、`dirty=false`、`failures=[]`；
  - unit：1079 passed，2 skipped；
  - guard：42 passed；
  - Runtime V3 R1 gate：305 passed；
  - golden/fault：19/19 passed；
  - frontend typecheck、i18n/labels/user-copy/table-paging/observed-values/glossary/time/number/
    analytics checks、Vite build 与 bundle-budget：全部 passed。
- 针对 R3.6 的 Web Intelligence、capability contracts、Knowledge BM25/SQL graph、配置、
  架构与前端合同测试均通过；完整门禁结果已覆盖最终提交。
- 最终工作树 clean；`skills/` 未改动。

## Kali 远端验证

Kali：`kali@10.134.86.80`，仓库 `/home/kali/netsec`，当前代码树已同步到
`a60e7f6f8`，工作树 clean。当前控制面使用文档规定的 SQLite 本机形态，默认 Knowledge
检索使用本地 SQL BM25 + SQL graph。

- Runtime V3 R1 gate：305 passed，19/19 golden/fault passed。
- R3.6 定向回归（Web Intelligence、Knowledge retrieval policy、控制面、架构、前端合同、
  部署清单等）：**203 passed**；随后在最终提交 `a60e7f6f8` 上完成设置页浏览器复验。
- SQLite：产品 schema 为 `netsec.runtime_v3_product_schema/3`；`runtime_v3_projects` 仅
  有 `project_id`；不存在 `runtime_v3_memory_legacy%` 表。

运行时 API 与浏览器验收：

- `GET /health`：`status=ok`，`build_revision=a60e7f6f87`，与本地最终提交一致，loopback 部署；
- `GET /model-provider`：`deepseek_official / deepseek-flash`、`configured=true`、22 个角色；
- `GET /model-provider/v3-roles`：3 个 core + 19 个 domain Role，无旧 V2 8 角色；
- `GET /runtime-config`：saved/active 均为 `retrieval.strategy=bm25`、
  `graph_expansion_enabled=true`、`semantic_enabled=false`、`reranker_enabled=false`、
  `external_search_enabled=false`、`knowledge_graph.provider=sql`；
- `POST /knowledge:search`：使用实际知识词查询时命中 `strategy=bm25_rrf`，通道包含 `bm25`
  及命中图谱实体时的 `graph`；`vector_backend=unavailable`，模型 reranker 未启用，trace 中的
  `deterministic_metadata` 仅表示本地确定性元数据排序；
- `GET /system/status`：`status=ok`、Knowledge `source_count=5`、`warnings=0`；
- `GET /tool-inventory`：318 项，layer 仅为 `agent_builtin / native_adapter / external_mcp`；
- `GET /runtime-v3/projects`、`GET /runtime-v3/runs`：返回空数组（fresh SQLite）；
- `GET /app/`：HTTP 200；Playwright/Edge 真实打开 `/app/settings`，进入“数据 / RAG”与
  “检索策略”，确认 7 个页签全部直接可见，BM25 默认、语义/向量未启用、重排未启用、外部检索
  未启用、图谱扩展已启用均正确；截图保存在本机
  `output/playwright/kali-retrieval-policy-a60.png`。

### 当前环境边界

默认 BM25 路径不依赖 Docker Knowledge 栈，已在当前 SQLite + SQL graph 配置上完成 API
与浏览器验收。可选的完整 Docker Knowledge 栈（PostgreSQL/pgvector、OpenSearch、Neo4j、
TEI）仍未启动：宿主机对 Docker Registry 的 TLS 链返回自签名 `Scholar Root CA v1`，且
本机没有已拉取镜像；本轮没有绕过 TLS 校验，也没有引入不可信公共镜像源。该项是宿主机
Registry/CA 环境阻塞，不能被表述为可选完整栈已验证通过。

## V3 权威门禁索引

- 影响范围选择：`tests/gates/runtime_v3_fast_gate.py`
- 离线 R1 golden/fault 门：`tests/gates/runtime_v3_r1_gate.py` +
  `tests/fixtures/runtime-v3/r1-gate.json`
- 指标 ratchet：`tests/gates/runtime_v3_metrics_gate.py` +
  `tests/fixtures/runtime-v3/metrics-baseline.json`
- 能力回归基线：`tests/fixtures/runtime-v3/capability-baseline.json`
- 运行后证据采集：`tests/tools/runtime_v3_acceptance_report.py`
- 完整回归入口：`tests/gates/release_regression_gate.py`

## 当前仓库约束

- 每个 runtime 责任只保留一套 V3 实现；不再保留“冻结”或兼容副本。
- 新能力包、Adapter、Role、Preset 或 Skill 只扩展数据/工具边界，不改 Kernel、Judge、结算、
  模型动作解析或前端固定业务流。
- 门禁、验收工具和机器消费基线不进入 `configs/`、`docs/`、`scripts/` 或产品目录。
- `skills/` 与 `knowledge/` 是外部能力源，不作为仓库清理目标。
