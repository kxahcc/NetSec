# Documentation Map

Runtime V3 的唯一设计与验收权威是仓库根目录的
[最终改进方案.md](../最终改进方案.md)。本目录只承载 V3 设计、合同、部署说明和当前有效审计记录。

## Maintained directories

| Path | Purpose | Git policy |
| --- | --- | --- |
| `docs/design/` | 当前 V3 架构、系统设计、产品蓝图和模块设计 | maintained; update with code changes |
| `docs/audit/` | V3 审计记录与 [runtime-v3-closure-ledger.md](audit/runtime-v3-closure-ledger.md) | maintained; append V3 history |
| `docs/guides/` | V3 使用入口、运行时生命周期与发布分支规则 | index/maintained |
| `docs/deployment/` | Runtime V3 Kali 部署、人工验证与故障排查 | maintained |
| `docs/runtime-v3-contracts/` | V3 可执行合同与 requirement ledger | maintained; contract authority |
| `docs/assets/` | README 和文档使用的受控图片 | maintained |

## Non-Git local archive

`ref/docs-archive/` 保存本机旧 v1/v2/interview 资料，以及从 V3 分支移出的 V2 白皮书、V2 审计台账、V2 用户手册、V2 历史 run/legacy 证据和 V2 专用门禁。`ref/` 已被 Git 忽略，不属于产品文档，也不得被代码、门禁或测试引用。

## Rules

1. 根目录最终方案是唯一 V3 设计权威；本目录不得产生第二份同义权威文档。
2. 根方案与 `docs/design/` 只保存当前有效设计。不得在主设计正文追加日期化 amendment、
   提交号、测试流水、实现结果或聊天摘录；新结论必须归并回所属章节或具名模块设计。
3. `docs/design/r0-implementation-roadmap.md` 是当前路线与任务状态表；状态在原地更新，
   不在文末堆叠“补记”。每个 `VERIFIED` 行只链接到审计账本，不复制执行日志。
4. `docs/audit/runtime-v3-closure-ledger.md` 是唯一可追加的实施与验收历史台账，记录
   exact commit、clean gate、Kali 回读、live 证据、失败分类和阻塞解除条件。
5. 门禁工具放 `tests/gates/`，验收工具放 `tests/tools/`，机器消费的验收产物、门禁清单、
   fixture 与预算基线放 `tests/fixtures/runtime-v3/`；不得混入 `configs/`、`docs/` 或产品目录。
6. 不向 `docs/` 添加 V2 历史运行记录、V2 台账或 V2 门禁；它们属于旧分支或 `ref/`。
7. 新文档必须选择上述目录之一，不允许继续堆在 `docs/` 根层。每份设计文档必须在开头说明
   它拥有的设计范围，且正文禁止写当前实现状态、clean gate 计数或提交哈希。
