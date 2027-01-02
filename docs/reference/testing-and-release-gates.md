# 测试与发布门禁

## 命令分层

| 目的 | 命令 | 典型耗时 |
| --- | --- | --- |
| 受影响单测 | `python -m pytest <files> -q` | 秒级 |
| 历史 Trace 根因挖掘 | `python tests/tools/runtime_v3_historical_trace_audit.py --root <历史运行目录> --output .tmp/traces/audit.json` | 秒级 |
| 快速 Runtime 门禁 | `python tests/gates/runtime_v3_fast_gate.py` | 分钟级 |
| 完整发布回归 | `python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json` | 较长 |
| Holdout/反过拟合 | `python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json` | 分钟级 |
| 发布包 smoke | `scripts/build_runtime_v3_distributions.py` + isolated wheel `netsec` CLI | 分钟级 |
| 文档布局与链接 | `python -m pytest tests/unit/test_docs_layout.py -q` | 秒级 |
| 分发边界 | `python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q` | 秒级 |

不要在 live 运行中调试集成问题；先用离线合同、golden replay、fault injection 和 holdout 收敛。
历史 SQLite Trace 以只读方式挖掘，先定位归一化问题簇，再建立最小离线 fixture 或 replay；
不要为了确认一个设计缺陷反复启动真实模型或官方靶场。

## 完整发布门禁包含

`release_regression_gate.py` 运行：

1. `tests/unit`；
2. `tests/guard`；
3. `tests/gates/runtime_v3_r1_gate.py`；
4. 前端 TypeScript typecheck 与 Vite build。

完整发布候选还需要：

1. `holdout_gate.py` 通过且通过数不低于 `regression-baseline.json` 的 `holdout_min_passed`；
2. 8 个独立 wheel 在仓库外隔离虚拟环境中可安装，`pip check`、`netsec --help`、`init`、`doctor` 与 `serve --check` 通过；
3. 便携包能实际构建，且版本与根 `VERSION` 一致。

输出的 JSON 记录 commit、dirty 状态、套件通过数、失败原因和日志尾部。发布要求：

```text
passed = true
dirty = false
failures = []
```

## 测试环境依赖

完整 CI 需要：

- Python 3.13+ 与项目 Python extras（`control-plane`、`model-litellm`、`browser`、`knowledge`、`capabilities`、`dev`）；
- Node.js 22+ 与 npm；
- Playwright Chromium；
- `nmap` 及基础系统工具。

缺少真实依赖时，对应测试应失败或明确 skip，不能把“工具不存在”写成成功，也不能删除 oracle 以绕过门禁。

## CI 触发与证据

`.github/workflows/runtime-v3-release-gate.yml` 对源码、配置、测试、版本、构建和 CI 改动运行，
也在 `v*` 标签上无条件运行；它重复本地 release/holdout 逻辑，并上传
`artifacts/final-release/` 作为构建证据。该工作流还实际构建 8 个 wheel 和便携包，在隔离 venv
中安装控制面/CLI wheel 并运行 `netsec --help/init/doctor`，防止“测试通过但发布包不可用”。

`.github/workflows/docs-quality.yml` 只处理文档与仓库治理变更，运行
`tests/unit/test_docs_layout.py` 与 `tests/unit/test_release_branch_policy.py`，不安装浏览器或
运行完整回归。文档工作流是快速反馈层，不能替代正式标签、代码改动或发布前的完整门禁。

## 门禁不变量

- 禁止为让实现通过而放宽 guard、验收期望、golden trace 或能力基线；
- `dirty=true`、失败或缺少证据的提交不能同步到稳定分支；
- `unit`、guard、R1 与 holdout 的通过数不得低于当前 ratchet 下限；
- 缓存命中、上下文水位、压缩目标和预算边界必须在变更前后对账；
- 对外部 live 未执行的项记录为 `not_run`/边界，不冒充通过；
- 失败记录写审计，而不是改写成成功。

