# 版本与发布流程

NetSec 使用“持续开发分支 + 不可变稳定快照”的发布模型。稳定分支不接收直接开发提交。

## 版本命名

- 产品版本遵循 `MAJOR.MINOR.PATCH`；
- 运行时兼容基线：`v3.0.0`，对应当时的稳定批准快照；
- 上一不可变 V3.1 基线：`v3.1.1`，更早基线：`v3.1.0`；
- 当前稳定版本：`v3.1.5`，根目录 `VERSION` 与各分发包版本为 `3.1.5`，对应不可变 annotated tag；
- V3.1 产品化、headless 评测基线与 V3.1.2–3.1.5 迭代不改变 V3.0 的运行时协议兼容性；
- 不兼容合同变更必须进入新主版本或提前记录 ADR 与迁移计划。
- 正式标签前可创建目标版本的 `vX.Y.Z-rc.N` 候选标签；候选、正式和稳定分支都不可重写或移动。

## 分支与提交命名

- 持久 V3 开发源为 `feat/runtime-v3-capability-expansion`，稳定引用来自由它同步的 `release/v3` 与 `main`；
- 日常工作可从开发源创建短生命周期分支：`feat/<topic>`、`fix/<topic>`、`docs/<topic>`、`refactor/<topic>`、`test/<topic>`、`chore/<topic>`；完成后合回开发源；
- 提交标题采用 `<type>(<scope>): <imperative summary>`；`type` 使用 `feat`、`fix`、`docs`、`refactor`、`test`、`chore`；
- 提交正文说明问题、通用根因、用户影响和已运行测试；不得把凭据、私有目标或生成产物写入提交；
- 稳定分支不接受直接开发提交，也不做 history rewrite 或 force-push。

## 分支归属

| 稳定引用 | 开发源 | 同步方式 | 说明 |
| --- | --- | --- | --- |
| `release/v1` | 独立历史仓库 | 手工历史快照 | 冻结，不并入 V3 历史 |
| `release/v2` | `dev/v2-development` | `scripts/sync_release_branch.py --version v2` | 冻结 |
| `release/v2.5` | `phase-r/v2` | `scripts/sync_release_branch.py --version v2.5` | 冻结 |
| `release/v3` | `feat/runtime-v3-capability-expansion` | `scripts/sync_release_branch.py --version v3` | 当前 V3 稳定发布线 |
| `main` | 最新稳定发布 | `--version v3` 同时更新 | 永远指向最新稳定版本 |

同步脚本默认 dry-run，只接受 clean worktree 和 fast-forward：

```bash
python scripts/sync_release_branch.py --version v3
python scripts/sync_release_branch.py --version v3 --apply
```

禁止对稳定分支 force-push、改写历史或移动已发布标签。若稳定分支与开发源分叉，先调查并回放变更，
不得用 `--force` 解决。

## 日常发布节奏

1. 在开发分支完成变更与相应最小测试；
2. 运行受影响测试，阶段收口运行完整 release gate 与 holdout；
3. 确保工作树干净、目标提交上 `dirty=false`、`failures=[]`；
4. 更新 `CHANGELOG.md` 与审计证据；
5. 推送开发分支，再执行同步脚本把同一提交快进到 `release/v3` 和 `main`；
6. 观察 GitHub Actions 对 `main`、`release/v3` 以及新标签的运行结果；
7. 同步部署目标（如 Kali），回读 `/health` 的真实 `build_revision`。

## 标签与 GitHub Release

- 稳定分支是移动指针；标签是永久锚点；
- 版本完成最终确认后创建 annotated tag；
- 标签一旦推送不可移动或删除；
- 是否创建 GitHub Release 属于产品发布决定，不自动由标签创建；
- `v3.1.5` 是当前 V3 稳定发布标签；`v3.1.1` 与 `v3.1.0` 是上一不可变基线，`v3.0.0` 是运行时兼容基线，
  `v3.0.0-rc.1` 作为历史预发布锚点保留。

## GitHub Actions 触发条件

CI 按改动范围分为两层：

- 仅修改文档、根 README/治理文本或 Issue/PR 模板时，
  `.github/workflows/docs-quality.yml` 运行文档布局、链接和发布治理检查；
- 修改源码、配置、测试、版本、构建脚本、CI 配置，或推送 `v*` 标签时，
  `.github/workflows/runtime-v3-release-gate.yml` 运行完整门禁。

完整工作流安装 Python/Node 依赖、`nmap` 与 Playwright Chromium，执行：

1. `release_regression_gate.py`；
2. `holdout_gate.py`；
3. 构建 8 个独立 wheel 与便携包；
4. 在仓库外隔离 venv 安装 wheel，执行 `pip check`、`netsec --help/init/doctor/serve --check`；
5. 上传 `artifacts/final-release/` 证据。

文档工作流只需 Python 与 `pytest`，不安装 Playwright 或运行完整回归。发布标签不受路径过滤影响，
仍始终执行完整门禁；`workflow_dispatch` 可手工触发任一层。

## 发布包与部署

- 8 个独立 wheel 由 `scripts/build_runtime_v3_distributions.py` 生成；
- 控制器与 Web 产物由 `deploy/scripts/host/package-runtime-v3-for-kali.ps1` 打包；
- Kali 端先用 `verify-package.sh --strict-clean` 验证 manifest、SBOM 和哈希；
- durable 运行状态不进入发布包。
