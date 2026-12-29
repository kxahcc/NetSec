# 安装、构建与运行

本页给出开发、本地运行和发布构建的命令。第一次使用请先完成
[首次本地启动](../tutorials/first-local-run.md)。

## 前置条件

- Python 3.13+；
- Node.js 22+ 与 npm；
- Git；
- 如需容器、Kali、知识栈或浏览器能力，按对应章节额外安装。

## 选择安装层

项目以“核心最小、能力外挂”为原则拆分可选依赖：

| 安装目标 | 命令 | 包含 |
| --- | --- | --- |
| 核心 Runtime | `pip install -e .` | Kernel、Harness、合同、模型与工具抽象 |
| 控制面与 Web API | `pip install -e ".[control-plane]"` | FastAPI、SQLite/SQLAlchemy、项目与控制面服务 |
| LiteLLM 网关 | `pip install -e ".[model-litellm]"` | LiteLLM 传输与模型目录 |
| 浏览器能力 | `pip install -e ".[browser]"` | Playwright Python 驱动 |
| Knowledge | `pip install -e ".[knowledge]"` | 文档解析、BM25、可选检索与图后端 |
| 安全能力包 | `pip install -e ".[capabilities]"` | MCP、解析器、求解器与 Textual/CLI 支持 |
| 开发测试 | `pip install -e ".[dev]"` | pytest |

本地产品开发常用组合：

```bash
python -m pip install -e ".[control-plane,model-litellm,browser,knowledge,capabilities,dev]"
```

安装 Playwright 浏览器二进制（未安装时 browser capability 会如实显示 unavailable）：

```bash
python -m playwright install chromium
```

## 构建 Web 控制台

```bash
npm --prefix apps/web ci
npm --prefix apps/web run build
```

`npm run build` 同时执行 TypeScript 类型检查、i18n/文案/分页/数值格式合同、Vite 构建和 bundle budget。
控制面从 `apps/web/dist/` 提供 `/app/`，因此后端更新后也要确认前端产物不是旧的。

## 初始化运行目录并启动

```bash
netsec init
netsec doctor --probe
netsec serve
```

- 默认 home 是 `runtime/`，可用 `NETSEC_HOME` 或 `--home` 指向持久目录；
- 默认监听 `127.0.0.1:8000`；
- 认证默认开启，只有明确使用 `--no-auth` 才关闭，且仅适用于受控本机调试；
- `netsec serve --check` 只校验配置和构建产品应用，不绑定端口；
- 后台恢复、持续任务 tick 与触发器派发可独立运行：`netsec worker` 或 `netsec worker --once`。

## 构建独立分发包

Runtime V3 由 8 个独立 wheel 组成，核心包不携带控制面、安全能力包、浏览器或 Knowledge 依赖：

```bash
python scripts/build_runtime_v3_distributions.py --output .tmp/wheels
```

构建控制面 wheel 前必须先完成上面的 Web 构建；wheel 会携带 `configs/runtime-v3/`、
`configs/shared/` 与 `apps/web/dist/`。因此把 8 个 wheel 安装到仓库外的独立虚拟环境后，
仍可执行 `netsec init`、`netsec doctor` 和 `netsec serve`。

依赖图与各单元职责见 [packages/README.md](../../packages/README.md)。构建结果应包含全部 8 个 wheel，
版本与根目录 [VERSION](../../VERSION) 一致。构建脚本会清理自身产生的 `build/` 和 `*.egg-info/`。

优先从本地 wheel 安装控制面及其可选能力，第三方依赖仍由 pip 从其配置的索引解析：

```bash
python -m pip install --find-links .tmp/wheels \
  "netsec-control-plane[browser,model-litellm]==3.1.1"
```

完全离线分发时，必须先把全部第三方依赖 wheel 也放入同一 wheelhouse，再使用 `--no-index`：

```bash
python -m pip install --no-index --find-links .tmp/wheels \
  'netsec-control-plane[browser,model-litellm]==3.1.1'
```

## 构建便携核心包

```bash
python deploy/runtime-v3/build_portable_bundle.py --output .tmp/netsec-runtime-v3-portable.tar.gz
```

便携包面向无控制面的 headless/竞赛运行，不包含 Web、Knowledge 服务或 Kali 工具链。
首次跑通完整 headless benchmark 见
[运行第一个 Headless Benchmark](../tutorials/run-first-headless-benchmark.md)；托管评测的包边界与
运行清单见 [运行 TSecBench 托管评测](run-tsecbench-evaluation.md)。

## 验证构建

```bash
python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q
python tests/gates/runtime_v3_fast_gate.py
python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json
python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json
```

完整门禁和证据字段见 [测试与发布门禁](../reference/testing-and-release-gates.md)。

## 不要打包的运行状态

发布包不得包含 `.venv/`、`node_modules/`、`dist/`（除非打包脚本显式嵌入 Web 静态产物）、`runtime/`、
`artifacts/`、`output/`、`ref/`、`.tmp/`、真实密钥或本机数据库。详细归属见
[维护仓库](maintain-repository.md)。

