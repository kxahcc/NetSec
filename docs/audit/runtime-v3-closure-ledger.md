# Runtime V3 Closure Ledger

本台账只记录 Runtime V3 的当前阶段收口状态与可复核证据。V2 runtime、worker、
workflow、历史 oracle、旧台账与旧门禁已经退出当前 V3 分支，保留在旧分支或本机
`ref/docs-archive/v2/` 中。

本轮收口的最终代码/测试提交：
`df7bc582fe65770b3f877e23f091520cf97e24e8`。仓库蓝图与兼容债务清理的主提交为
`249b9514b`，用户可见术语收口为 `a500d049c`；最终提交补充了 Knowledge maintenance
daemon 的确定性 clock 注入与测试修复。

## 阶段状态

| 阶段 | 范围 | 权威设计 | 验收状态 |
| --- | --- | --- | --- |
| R0 | Preset × Role、AgentInstance/委派、能力披露、上下文/记忆、多环境模型与路线图 | `docs/design/agent-harness-blueprint.md`、`r0-design-decisions.md`、`r0-implementation-roadmap.md` | 已确认 |
| R1 | Runtime V3 Kernel、Harness、工具运行时、上下文压缩、四层记忆、竞赛/持续运行、指标与 golden/fault 门 | `docs/runtime-v3-contracts/12-21`、`docs/design/h-m*` | 已收口 |
| R2 | 产品数据基础：Project、不可变配置快照、WorkSession、资源策略、能力结果归一化与项目读模型 | `docs/design/r2-product-data-foundation-design.md` | 已收口 |
| R3 | 统一产品工作台：项目管理、专业模式、项目任务、Agent Chat、EvaluatorTrace、AgentTree | `docs/design/r3-product-workbench-design.md` | 已收口 |
| R3.5 | 项目级仓库、依赖边界、V2 退场、测试/门禁归位、V3 兼容债务清除 | `docs/design/repository-architecture.md` | **已收口（代码与本机形态）** |

R4-R5 不在本次仓库清理收口声明内；不会用本次验收替代后续能力扩展与成熟化门禁。

## R3.5 本轮实际完成项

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

## 回归基数变更说明

V2 runtime、worker、workflow、config、history 与 gate 测试已经从 V3 分支物理删除，因此
`tests/fixtures/runtime-v3/regression-baseline.json` 的下限改为 V3-only 套件基线：
unit 1066、guard 42、R1 304、golden/fault 19。该变更只针对已退场的 V2 测试类别，
没有删除或弱化 V3 capability、上下文、缓存、证据绑定、恢复或 golden/fault oracle；
这些独立门槛仍分别由 `capability-baseline.json`、`metrics-baseline.json` 和 R1 gate 执行。
本次最终干净提交上实际 unit 为 1067 passed / 2 skipped，高于该下限。

## 本地最终验证

在干净提交 `df7bc582f` 上执行：

- `python tests/gates/release_regression_gate.py --output .tmp/release-regression-df7bc582f.json`
  - `passed=true`、`dirty=false`、`failures=[]`；
  - unit：1067 passed，2 skipped；
  - guard：42 passed；
  - Runtime V3 R1 gate：304 passed；
  - golden/fault：19/19 passed；
  - frontend typecheck、i18n/labels/user-copy/table-paging/observed-values/glossary/time/number/
    analytics checks、Vite build 与 bundle-budget：全部 passed。
- `git diff --check` 通过；最终工作树 clean；`skills/` 未改动。

## Kali 远端验证

Kali：`kali@10.134.86.80`，仓库 `/home/kali/netsec`，当前代码树已同步到
`df7bc582f`，工作树 clean。旧 PostgreSQL 配置和旧 schema 数据库保留在运行目录备份中，
新控制面使用文档规定的 SQLite 本机形态。

- Runtime V3 R1 gate：304 passed，19/19 golden/fault passed。
- 定向回归（guard、架构、Project/WorkSession、资源策略、记忆隔离、domain agents、角色模型、
  Knowledge、API、docs/requirement ledger、fast gate 等）：**310 passed**。
- Knowledge maintenance daemon 的墙钟 flaky 测试已改为局部 clock 注入，Kali 全量定向回归
  重跑稳定通过。
- SQLite：产品 schema 为 `netsec.runtime_v3_product_schema/3`；`runtime_v3_projects` 仅
  有 `project_id`；不存在 `runtime_v3_memory_legacy%` 表。

运行时 API 与浏览器验收：

- `GET /health`：`status=ok`，`build_revision` 与部署 checkout 一致，loopback 部署；
- `GET /model-provider`：`deepseek_official / deepseek-flash`、`configured=true`、22 个角色；
- `GET /model-provider/v3-roles`：3 个 core + 19 个 domain Role，无旧 V2 8 角色；
- `GET /system/status`：`status=ok`、Knowledge `source_count=5`、`warnings=0`；
- `GET /tool-inventory`：318 项，layer 仅为 `agent_builtin / native_adapter / external_mcp`；
- `GET /runtime-v3/projects`、`GET /runtime-v3/runs`：返回空数组（fresh SQLite）；
- `GET /app/`：HTTP 200；Playwright/Edge 真实打开 `/app/agent`、`/app/settings`、`/app/projects`，
  中文导航、连接状态、模型名、22 个角色、项目空态和设置页术语均正确；
  截图保存在本机 `output/playwright/kali-agent-v3.png`、`kali-settings-v3.png`。

### 当前环境边界

Kali 的完整 Docker Knowledge 栈（PostgreSQL/pgvector、OpenSearch、Neo4j、TEI）尚未启动：
宿主机对 Docker Registry 的 TLS 链返回自签名 `Scholar Root CA v1`，且本机没有已拉取镜像；
本轮没有绕过 TLS 校验，也没有引入不可信公共镜像源。实际运行中的控制面使用受支持的
SQLite + Ollama `bge-m3` embedding + SQL graph + local object storage；reranker 与
OpenSearch 明确为 disabled。该项是宿主机 Registry/CA 环境阻塞，不是 Runtime V3 代码
路径回退或已通过项。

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
