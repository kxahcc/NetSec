# Documentation Map

Runtime V3 的唯一设计与验收权威是仓库根目录的
[最终改进方案.md](../最终改进方案.md)。本目录只承载其支撑材料、发布门和历史证据。

## Maintained directories

| Path | Purpose | Git policy |
| --- | --- | --- |
| `docs/design/` | 当前架构、系统设计、adapter 和协议说明 | maintained; update with code changes |
| `docs/audit/` | 当前审计、整改台账和人工评审记录 | maintained; append audit history |
| `docs/gates/` | 当前可由脚本消费的 release gate、baseline、ownership 和 acceptance 文件 | stable machine paths |
| `docs/guides/` | 当前 V3 使用入口索引；V2 用户手册已归档到 `ref/` | index only |
| `docs/deployment/` | Runtime V3 Kali 部署、人工验证与故障排查 | maintained |
| `docs/runtime-v3-contracts/` | V3 可执行合同规范与 ownership documents | maintained; Phase 0.5 authority |
| `docs/history/runs/` | 仅保留被当前 gate、ledger 或测试实际引用的历史证据 | immutable; do not add new V2 runs |
| `docs/history/legacy/v2/` | 仅保留 V2 constraint guard 必需的 `tools/constraint_check.py` 与评审-12 文档 | frozen guard fixture |
| `docs/assets/` | README 和文档使用的受控图片 | maintained |

## Non-Git local archive

`ref/docs-archive/` 保存开发机上的旧 v1/v2/interview 资料以及本轮从 Git 跟踪区
移出的 V2 白皮书、系统说明、V2 审计、V2 用户手册、V2 gate 叙事文档和未被当前门禁
引用的历史运行证据。`ref/` 已被 Git 忽略，不属于产品文档，也不得被代码、release
gate 或测试引用。

## Rules

1. 根目录最终方案是唯一 V3 设计权威；本目录不得产生第二份同义权威文档。
2. 当前设计变化更新 `docs/design/`，历史运行证据不得改写。
3. 机器消费的 release gate/baseline 只能放 `docs/gates/`；测试专用门禁清单与预算基线放 `tests/fixtures/runtime-v3/`，不得混入 `configs/`。
4. 当前被 gate/ledger 引用的历史证据保留在 `docs/history/runs/`；不再被引用的历史 run 不继续占用当前分支。
5. 新文档必须选择上述目录之一，不允许继续堆在 `docs/` 根层。
