# Documentation Map

Runtime V3 的唯一设计与验收权威是仓库根目录的
[最终改进方案.md](../最终改进方案.md)。本目录只承载其支撑材料、发布门和历史证据。

## Maintained directories

| Path | Purpose | Git policy |
| --- | --- | --- |
| `docs/design/` | 当前架构、系统设计、adapter 和协议说明 | maintained; update with code changes |
| `docs/audit/` | 当前审计、整改台账和人工评审记录 | maintained; append audit history |
| `docs/gates/` | 当前可由脚本消费的 release gate、baseline、ownership 和 acceptance 文件 | stable machine paths |
| `docs/guides/` | 最终用户操作手册 | maintained |
| `docs/deployment/` | Kali、容器和环境部署手册 | maintained |
| `docs/runtime-v3-contracts/` | V3 可执行合同规范与 ownership documents | maintained; Phase 0.5 authority |
| `docs/history/runs/` | Rxx 运行 trace、report、scorecard 和修复后证据 | immutable history |
| `docs/history/legacy/` | 已退役 V2 设计、交接、日志和旧 gate 输出 | immutable archive |
| `docs/assets/` | README 和文档使用的受控图片 | maintained |

## Non-Git local archive

`ref/docs-archive/` 保存开发机上的旧 v1/v2/interview 资料。`ref/` 已被 Git 忽略，
这些内容不属于产品文档，也不得被代码、release gate 或测试引用。

## Rules

1. 根目录最终方案是唯一 V3 设计权威；本目录不得产生第二份同义权威文档。
2. 当前设计变化更新 `docs/design/`，历史运行证据不得改写。
3. 机器消费的 gate/baseline 只能放 `docs/gates/`，移动时必须同步脚本和测试路径。
4. 已完成 run 的证据只能追加到 `docs/history/runs/`。
5. 新文档必须选择上述目录之一，不允许继续堆在 `docs/` 根层。

