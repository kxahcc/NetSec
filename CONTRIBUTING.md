# 贡献指南

感谢参与 NetSec Agent Runtime V3。所有开发都应保持授权安全使用边界，并遵守仓库的架构、合同、证据与文档约束。

## 开发环境

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -e ".[control-plane,model-litellm,browser,knowledge,capabilities,dev]"
npm --prefix apps/web ci
npm --prefix apps/web run build
```

PowerShell 激活命令为 `.\.venv\Scripts\Activate.ps1`。首次运行看
[首次本地启动](docs/tutorials/first-local-run.md)，配置细节看 [操作指南](docs/how-to/README.md)。

## 开始修改前

先阅读 [AGENTS.md](AGENTS.md)，以及以下权威文档：

- [总体设计与验收规范](docs/design/runtime-v3-authoritative-design.md)；
- [Runtime V3 可执行合同](docs/runtime-v3-contracts/README.md)；
- [仓库架构](docs/design/repository-architecture.md)；
- [收口账本](docs/audit/runtime-v3-closure-ledger.md)。

## 设计原则

1. 模型负责探索、机制与工具选择；平台负责 Scope、审批、证据、清理、终态和结算。
2. 核心 Runtime 保持轻量；新能力优先通过 Capability Pack、Adapter、Role/Skill 或外部服务接入。
3. 修复必须针对共同根因，不为某个靶场、URL 或 payload 写特判。
4. 不通过放宽 guard、删除验收 oracle 或改写期望来让失败测试变绿。
5. 必须保持稳定上下文前缀、append-only 历史和预算/缓存不变量。
6. 有副作用动作必须具备 baseline、rollback 与同路径 readback 证明。

## 测试要求

开发中只运行受影响测试，避免每次修改都跑完整回归：

```bash
python -m pytest tests/unit/<affected_test>.py -q
npm --prefix apps/web run typecheck
npm --prefix apps/web run check:i18n
```

阶段收口前必须使用干净提交运行：

```bash
python tests/gates/release_regression_gate.py --output artifacts/release-regression-gate.json
python tests/gates/holdout_gate.py --output artifacts/release-holdout-gate.json
```

决定是否需要完整门禁的依据是改动边界与风险：Runtime/Harness/合同/门禁/分发/全局配置变更需完整
release 与 holdout；纯文案或单页 UI 至少运行对应前端合同与浏览器检查；文档变更运行文档布局门禁。

## 文档变更

- 用户和产品文档按 Diátaxis 放入 `docs/tutorials/`、`docs/how-to/`、`docs/reference/` 或
  `docs/explanation/`；
- 当前有效设计只写 `docs/design/` 与 `docs/runtime-v3-contracts/`，不追加日期化补丁或提交流水；
- 提交号、门禁计数、Kali 回读和失败修复只写 `docs/audit/`；
- 修改文档后运行 `python -m pytest tests/unit/test_docs_layout.py -q`；
- 文档中的命令应能在干净环境或真实部署中复现。

## Git 与发布工作流

1. 当前 V3 开发分支为 `feat/runtime-v3-capability-expansion`；
2. 不在 `main`、`release/v3` 等稳定分支直接开发；
3. 短生命周期分支按 `feat/`、`fix/`、`docs/`、`refactor/`、`test/`、`chore/` 命名；提交标题采用 `<type>(<scope>): <summary>`；
4. 提交前保证 `git status` 干净并检查无秘密/临时产物；
5. 推送开发分支后，用 `python scripts/sync_release_branch.py --version v3 --apply` 快进同步稳定分支；
6. 标签是不可变发布锚点，不移动、不删除；
7. 等待 GitHub Actions 对目标提交/标签通过。

详见 [版本与发布](docs/how-to/release-and-versioning.md)。

## 清理与隐私

- 不要把 API Key、管理员密码、Cookie、私钥、真实目标敏感数据或 `runtime/` durable 状态提交到 Git；
- 测试临时文件放 `.tmp/`，避免在根目录生成杂项；
- 大阶段结束后按 [维护仓库](docs/how-to/maintain-repository.md) 的 dry-run/apply 流程清理；
- 不在公开 issue 中披露安全漏洞，先看 [SECURITY.md](SECURITY.md)。

