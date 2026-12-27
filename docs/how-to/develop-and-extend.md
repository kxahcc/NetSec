# 开发与扩展

本页把开发者从本地环境带到第一项通过合同测试的扩展。完整贡献流程见根目录
[CONTRIBUTING.md](../../CONTRIBUTING.md)，工程约束见 [AGENTS.md](../../AGENTS.md)。

## 本地开发环境

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[control-plane,model-litellm,browser,knowledge,capabilities,dev]"
npm --prefix apps/web ci
npm --prefix apps/web run build
netsec doctor --probe
```

仅开发前端时可运行 `npm --prefix apps/web run dev`，控制面用 `netsec serve` 启动；后端 API 已允许本地 Vite 开发源。
PowerShell 激活命令为 `.\.venv\Scripts\Activate.ps1`。

## 先定位架构入口

| 要修改的区域 | 主入口 | 必读约束 |
| --- | --- | --- |
| Kernel / Harness / 上下文 / 证据 | `agent/kernel/`、`agent/harness/`、`agent/runtime/`、`agent/verification/` | [总体设计与验收规范](../design/runtime-v3-authoritative-design.md)、[可执行合同](../runtime-v3-contracts/README.md) |
| 能力与工具 | `agent/tools/`、`agent/runtime/capabilities.py`、`agent/runtime/tool_runtime.py` | [Capability Pack SDK](../design/capability-pack-sdk.md)、[能力矩阵](../runtime-v3-contracts/28-unified-capability-matrix.md) |
| 执行环境 | `services/execution/` | [执行环境合同](../design/operator-environment-and-external-tool-registry-design.md) |
| 产品 API 与持久化 | `services/control_plane/` | [仓库架构](../design/repository-architecture.md)、[产品数据基础](../design/r2-product-data-foundation-design.md) |
| Knowledge / Web Intel / MCP | `services/knowledge/`、`services/web_intel/`、`services/control_plane/mcp_*` | 对应设计和 readiness/证据合同 |
| Web 控制台 | `apps/web/src/` | [前端体验蓝图](../design/frontend-experience-blueprint.md)、i18n/分页/数值格式检查 |

目录职责地图见 [repository-map.md](../reference/repository-map.md)。

## 添加一个领域能力

优先路径：

1. 在 Capability Pack 中声明 capability、输入/输出、scope、effect class 和 provider；
2. 实现真实 provider、超时/截断/脱敏和 canonical normalizer；
3. 将产物写入任务 workspace 的受控目录，并在 Observation 中返回稳定引用；
4. 添加正常、失败、超时、越权、空结果与结果归一化测试；
5. 如为有副作用能力，补齐 baseline、rollback、同路径 readback 与清理证明；
6. 更新能力矩阵、产品文档（如用户可见状态改变）和审计；
7. 用 [统一能力矩阵](../runtime-v3-contracts/28-unified-capability-matrix.md) 的成熟度定义判断是否仍为 `partial`。

不修改 Kernel、Judge、settlement 或前端固定流程来“适配一个靶场/工具”。如果必须修改核心合同，先写设计变更和迁移/回归方案。

## 接入外部 CLI 或 MCP

- 比赛 VM 的任意只读/受控 CLI 可通过 `exec.process.run` / `shell.exec` 运行；
- 需要稳定 typed schema 时，使用外部 CLI 清单导入，声明 executable、flag、参数模式、effect、scope 和可选输出投影；
- MCP 工具在 `netsec env mcp` 或设置页注册，先 probe/审核服务器与 schema，再批准；
- 未识别 effect 默认保守处理，不能让模型自行宣称只读。

## 添加 Role、Preset 或 Adapter

- Role/Preset：更新 `configs/runtime-v3/domain-agents.yaml` / `presets.yaml` 及相应模型/能力测试；
- Benchmark/Evaluator：按 [benchmark-adapter-boundary.md](../design/benchmark-adapter-boundary.md) 只声明目标绑定、提交与官方反馈，不在前端或 Kernel 分支中写题目逻辑；
- 新能力包分发：遵循 [Capability Pack SDK](../design/capability-pack-sdk.md) 的 entry-point 合同，并保持核心轮子依赖最轻。

## 开发验证顺序

1. 先运行受影响单测与 guard；
2. 前端变更运行 `npm --prefix apps/web run typecheck`、`check:i18n` 和对应页面浏览器检查；
3. 文档变更运行 `python -m pytest tests/unit/test_docs_layout.py -q`；
4. 分发/版本变更运行 `python scripts/build_runtime_v3_distributions.py --output .tmp/wheels` 与分发边界测试；
5. 阶段收口运行 release regression 与 holdout，禁止用 live run 当集成调试器。

## 调试与故障信息

优先使用最小复现、fixture、recorded/replay provider 与事件/证据投影定位问题。需要反馈问题时提供：

- 版本/commit、`netsec doctor --json`、`/health` 的脱敏结果；
- 最小输入、期望、实际、Run ID/时间线摘要；
- 不得附带 API Key、密码、Cookie、私钥或未授权目标数据。

