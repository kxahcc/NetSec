# Documentation Map

Runtime V3 的唯一设计与验收权威是仓库根目录的
[最终改进方案.md](../最终改进方案.md)。本目录只承载 V3 设计、合同、部署说明和当前有效审计记录。

## Maintained directories

| Path | Purpose | Git policy |
| --- | --- | --- |
| `docs/design/` | 当前 V3 架构、系统设计、产品蓝图和模块设计 | maintained; update with code changes |
| `docs/audit/` | V3 审计记录与 [runtime-v3-closure-ledger.md](audit/runtime-v3-closure-ledger.md) | maintained; append V3 history |
| `docs/gates/` | V3 机器消费验收产物 | stable machine paths |
| `docs/guides/` | V3 使用入口索引 | index only |
| `docs/deployment/` | Runtime V3 Kali 部署、人工验证与故障排查 | maintained |
| `docs/runtime-v3-contracts/` | V3 可执行合同与 requirement ledger | maintained; contract authority |
| `docs/assets/` | README 和文档使用的受控图片 | maintained |

## Non-Git local archive

`ref/docs-archive/` 保存本机旧 v1/v2/interview 资料，以及从 V3 分支移出的 V2 白皮书、V2 审计台账、V2 用户手册、V2 历史 run/legacy 证据和 V2 专用门禁。`ref/` 已被 Git 忽略，不属于产品文档，也不得被代码、门禁或测试引用。

## Rules

1. 根目录最终方案是唯一 V3 设计权威；本目录不得产生第二份同义权威文档。
2. 当前 V3 设计变化更新 `docs/design/`；阶段状态只更新 `docs/audit/runtime-v3-closure-ledger.md`。
3. 机器消费的 V3 验收门文件放 `docs/gates/`；测试专用清单、fixture 与预算基线放 `tests/fixtures/runtime-v3/`；不得混入 `configs/`。
4. 不向 `docs/` 添加 V2 历史运行记录、V2 台账或 V2 门禁；它们属于旧分支或 `ref/`。
5. 新文档必须选择上述目录之一，不允许继续堆在 `docs/` 根层。
