# 文档系统

NetSec 的产品文档采用 [Diátaxis](https://diataxis.fr/) 四类结构。分类依据是“读者正在尝试完成什么”，
不是“文档放在哪个模块”。

## 四个象限

| 目录 | 读者需求 | 写作形式 | 不写什么 |
| --- | --- | --- | --- |
| `docs/tutorials/` | 学习，从零完成一次 | 固定路径、顺序步骤、每步可验收 | 不堆全量参数和分支 |
| `docs/how-to/` | 完成具体任务 | 前置条件、命令、决策与边界 | 不从零科普 |
| `docs/reference/` | 查询准确事实 | 表、字段、路径、命令与状态 | 不讲长篇背景 |
| `docs/explanation/` | 理解设计和取舍 | 概念模型、所有权、原因与约束 | 不充当操作手册 |

`docs/product/` 独立承载产品概览、能力现状和已知限制；`docs/decisions/` 只是架构/产品决策索引，不复制规范正文。

## 与工程文档的关系

- `docs/design/`、`docs/runtime-v3-contracts/` 是工程真值，不复制到四个象限；
- 四类产品文档用简短说明和链接引用这些真值，避免双重维护；
- `docs/audit/` 是历史证据，不是用户指南；
- 根目录 [README.md](../../README.md)、[README.en.md](../../README.en.md)、[CHANGELOG.md](../../CHANGELOG.md)、
  [CONTRIBUTING.md](../../CONTRIBUTING.md) 和 [SECURITY.md](../../SECURITY.md) 提供产品入口与治理说明。

## 文档变更检查

```bash
python -m pytest tests/unit/test_docs_layout.py -q
```

门禁检查：

- 根层只能有 `docs/README.md`；
- 四类目录和相关内部目录必须存在；
- 本地 Markdown 链接必须解析；
- README 中的本地图片必须存在，根中英文入口必须互链并引用当前产品截图；
- 根方案与设计文档不能混入日期化补丁、提交号或实现计数；
- 设计文档必须声明当前有效状态；
- `docs/design/`、`docs/runtime-v3-contracts/` 与 `docs/audit/` 的 README 必须逐个链接该目录内全部活动文档；
- 当前合同目录不得嵌入历史提交号或测试通过数，历史验收只进入 `docs/audit/`。

## 维护原则

1. 先确定读者需求，再决定应放哪个象限；
2. 新事实变更时同时更新 owning document 和相关测试；
3. 不在设计正文追加“日期化补记”，历史放审计账本；
4. 不复制已有的 canonical 文档；链接到 owner；
5. 操作命令必须在 clean 环境或真实部署回读中验证。

