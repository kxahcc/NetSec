# Runtime V3 Closure Ledger

本台账只记录 Runtime V3 的阶段性收口状态与可复核证据。V2 历史运行、旧审计台账与历史门禁
已归档到 git 忽略的 `ref/docs-archive/v2/`，不属于 V3 当前分支。

## 已收口阶段

| 阶段 | 范围 | 权威设计 | 验收状态 |
| --- | --- | --- | --- |
| R0 | Preset × Role、AgentInstance/委派、能力披露、上下文/记忆、多环境模型与路线图 | `docs/design/agent-harness-blueprint.md`、`r0-design-decisions.md`、`r0-implementation-roadmap.md` | 已确认 |
| R1 | Runtime V3 Kernel、Harness、工具运行时、上下文压缩、四层记忆、竞赛/持续运行、指标与 golden/fault 门 | `docs/runtime-v3-contracts/12-21`、`docs/design/h-m*` | 已收口 |
| R2 | 产品数据基础：Project、不可变配置快照、WorkSession、资源策略、能力结果归一化与项目读模型 | `docs/design/r2-product-data-foundation-design.md` | 已收口 |
| R3 | 统一产品工作台：项目管理、专业模式、项目任务、Agent Chat、EvaluatorTrace、AgentTree | `docs/design/r3-product-workbench-design.md` | 已收口 |
| R3.5 | 项目级仓库与架构整理：`agent/runtime` 为 V3 核心、`services/` 为平台业务、V2 文档/门禁退场、配置/测试资产归位 | `docs/design/repository-architecture.md` | 已收口（最终代码提交 `f5d3e8bd2`） |

## R3.5 收口证据

- 主体实现提交：`b09d42822`（`refactor(runtime-v3): move runtime core into agent and purge V2 history`）；
  远端验收中暴露的两个收尾修复：`5ffc6263e`（移除 requirement ledger 对未跟踪 runtime
  产物的引用）、`f5d3e8bd2`（portable bundle 补入 `presets.yaml`，确保可独立运行）；
- `agent/runtime/` 承接原 `services/control_plane/netsec_agent_framework/runtime_v3/` 全部 V3
  kernel、harness、能力 pack、工具运行时与事件/证据/报告实现；导入、打包、部署路径与
  `pyproject.toml` 同步更新；
- `docs/history`、V2 审计台账/审计清单、V2 单一终止合同与 V2 专用门禁/脚本/测试移出 V3
  Git（本地归档到 `ref/docs-archive/v2/`）；
- `configs/runtime-v3/` 与 `configs/shared/` 归位；测试专用清单/基线统一移入
  `tests/fixtures/runtime-v3/`（`r1-gate.json`、`metrics-baseline.json`、
  `capability-baseline.json`、`regression-baseline.json`）；
- T3 全量回归门改为 `unit + guard + tests/gates/runtime_v3_r1_gate.py + frontend`；
  `release_gate.py`、V2 closure ledger、V2 capability/history gate 已退场；
- `skills/` 未改动（外部 V3 能力语料，不属于 V2 工程债）。

本地验证：

- `python tests/gates/runtime_v3_r1_gate.py`：`328 passed`，19/19 golden/fault 全部 passed；
- `python -m pytest -q tests/guard`：`174 passed`；
- 定向 API/frontend/CLI/打包/deploy/docs/acceptance/regression/holdout/portable/canonical-ledger
  测试：`158 passed`；
- `npm --prefix apps/web run typecheck` 通过；`npm --prefix apps/web run build` 通过且
  bundle budget check 通过；
- 最终代码提交 `f5d3e8bd2` 上再次执行 `runtime_v3_r1_gate.py`：`328 passed`、19/19 golden/fault。

Kali 远端验证（`/home/kali/netsec` 已同步到 `f5d3e8bd2`，工作区 clean）：

- `tests/gates/runtime_v3_r1_gate.py`：`328 passed`、19/19 golden/fault；
- portable bundle / headless / acceptance report / release regression gate / docs layout /
  acceptance entrypoint / requirement ledger 定向测试：`33 passed`；
- `npm --prefix apps/web run typecheck` 通过；远端 editable install 已按新
  `pyproject.toml`（`agent.runtime`）刷新；
- 未启动 live run；未以 live run 替代离线合同/门禁验收。

## V3 门禁与证据

- 影响范围选择：`tests/gates/runtime_v3_fast_gate.py`
- 离线 R1 golden/fault 门：`tests/gates/runtime_v3_r1_gate.py` + `tests/fixtures/runtime-v3/r1-gate.json`
- 指标 ratchet：`tests/gates/runtime_v3_metrics_gate.py` + `tests/fixtures/runtime-v3/metrics-baseline.json`
- 产物验收：`scripts/runtime_v3_acceptance_report.py`
- 完整回归入口（T3）：`tests/gates/release_regression_gate.py`（unit + guard + Runtime V3 R1 gate + frontend）

## 当前仓库约束

- V3 主循环、Harness、上下文、记忆、委派、工具运行时与能力 pack 位于 `agent/runtime/`。
- 平台业务与外围服务位于 `services/`；不得在服务层再实现 Agent 主循环。
- 测试专用清单和基线位于 `tests/fixtures/runtime-v3/`；`configs/` 只放产品/运营配置。
- V2 历史文档、历史运行证据、旧 closure ledger 和 V2 专用门禁不在 V3 Git 中。
- `skills/` 是 V3 的外部技能能力库，不属于 V2 工程债，不参与清理。
