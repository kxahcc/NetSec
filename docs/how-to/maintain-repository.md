# 维护仓库

Runtime V3 保持一个源码树，并把源码、配置、durable 状态、生成物和归档分开治理。

## 目录与所有权

| 路径 | Git | 所有者 | 生命周期 |
| --- | --- | --- | --- |
| `agent/`, `services/`, `packages/`, `apps/web/src/`, `deploy/` | tracked | 产品维护者 | 通过评审和测试变更 |
| `configs/runtime-v3/`, `configs/shared/` | tracked | 配置维护者 | 只读默认值；操作员覆盖在 `runtime/` |
| `docs/product/`, `docs/tutorials/`, `docs/how-to/`, `docs/reference/`, `docs/explanation/` | tracked | 文档维护者 | 产品现状与按 Diátaxis 组织的用户/运维文档 |
| `docs/design/`, `docs/runtime-v3-contracts/` | tracked | 设计/合同所有者 | 只保存当前有效设计 |
| `docs/decisions/` | tracked | 设计/维护者 | 决策索引；正文仍归权威设计/ADR |
| `docs/audit/` | tracked | 验收所有者 | 记录可复核历史与收口证据 |
| `tests/` | tracked | 验证所有者 | 测试与 fixture 留在拥有目录 |
| `skills/`, `knowledge/` | tracked/内容忽略 | 能力所有者 | 外部能力源，不作为仓库缓存清理目标 |
| `runtime/{config,secrets,state}` | ignored | 本地操作员 | durable，迁移前必须备份 |
| `runtime/{gates,tmp,diagnostics,ui-audit*}` | ignored | 开发/验收 | 阶段后可清理的生成物 |
| `.tmp/` | ignored | 工具 | pytest、Ruff、wheel 与传输临时物 |
| `output/`, `artifacts/` | ignored | 构建/验收 | 仅保留当前需要审查的证据与包 |
| `apps/web/node_modules/`, `apps/web/dist/` | ignored | 前端工具 | 可重建；发布前按需构建 |
| `ref/` | ignored | 本机归档 | V1/V2 历史参考，不被产品代码引用 |

根目录 `conftest.py` 是 pytest 的早期配置钩子，必须在仓库根并在测试收集前初始化 `.tmp/pytest`；它不是产品运行脚本，
也不应移动进业务目录。

## 文档纪律

1. 先判断内容是产品事实、教程、操作指南、参考资料还是原理解释，再选择对应目录；
2. `docs/design/runtime-v3-authoritative-design.md` 是规范权威；`docs/design/` 保存详细设计，`docs/runtime-v3-contracts/` 保存可执行合同；
3. `docs/product/` 只描述用户可见能力与限制，详细设计不在此重复；
4. 设计正文只写当前有效设计，不追加日期化补丁、提交号、测试计数或聊天记录；
5. 提交号、门禁计数、Kali 回读和失败修复只记录在 `docs/audit/runtime-v3-closure-ledger.md` 及链接审计中；
6. 根 README 与 README.en 保持产品入口，不放流水账；历史材料只进 `docs/audit/` 或本机 `ref/`；
7. 修改文档后运行 `python -m pytest tests/unit/test_docs_layout.py -q`，确保目录、链接、索引与状态声明有效。

详细分类规则见 [文档系统参考](../reference/documentation-system.md)。

## 清理规则

先 dry-run，再 apply：

```bash
python scripts/cleanup_dev_tmp.py --runtime-generated
python scripts/cleanup_dev_tmp.py --runtime-generated --apply
```

`--runtime-generated` 只考虑 `runtime/gates`、`runtime/tmp`、`runtime/diagnostics` 与
`runtime/ui-audit*`；绝不清理 `runtime/{config,secrets,state}`、`skills/`、`knowledge/`、`output/` 或 `artifacts/`。

不要增加定时清理守护进程。每个大阶段结束时由维护者在控制机与 Kali 各做一次 dry-run/apply 并记录
释放空间。完整存储保留策略见 [部署并运维 Kali 服务](deploy-and-operate-kali.md)。

## 测试分层

- **快速反馈**：运行受影响测试文件，不使用 live run 调试；
- **合同/架构回归**：`python -m pytest tests/guard -q` 与相关 R1/golden 测试；
- **阶段收口**：`python tests/gates/release_regression_gate.py` 与 `holdout_gate.py`；
- **真实环境验收**：只在 clean 提交、提前配置预算和超时的前提下运行；真实运行不替代离线门禁。

## 文档与发布前检查

```bash
python -m pytest tests/unit/test_docs_layout.py -q
npm --prefix apps/web run typecheck
npm --prefix apps/web run check:i18n
python -m pytest tests/unit/test_runtime_v3_distribution_boundaries.py -q
```

发布包的排除项与目录边界见 [安装、构建与运行](install-build-and-run.md) 和
[仓库目录地图](../reference/repository-map.md)。
