# NetSec Agent Runtime V3 文档中心

产品主页见根目录 [README.md](../README.md)。本目录是产品文档与工程知识的统一入口：
用户与运维文档按 [Diátaxis](https://diataxis.fr/) 组织，详细设计、可执行合同和验收证据保留在各自拥有者目录。

当前稳定版本为 `V3.1.5`（运行时合同保持 V3.0 兼容），上一不可变基线为 `V3.1.1`，
更早基线为 `V3.1.0`，
运行时兼容基线为 `V3.0.0`。
版本真值见根目录 [VERSION](../VERSION)，变化见 [CHANGELOG.md](../CHANGELOG.md)。

## 按读者身份

| 我是谁 | 建议阅读顺序 |
| --- | --- |
| 第一次接触产品 | [产品概览](product/overview.md) → [能力现状](product/capabilities.md) → [首次本地启动](tutorials/first-local-run.md) |
| 日常使用者 | [操作指南索引](how-to/README.md) → 模型、环境、项目材料、任务运行 |
| 高级用户/运维者 | [模型与预算](how-to/configure-models-and-budgets.md)、[执行环境](how-to/configure-execution-environments.md)、[Kali 运维](how-to/deploy-and-operate-kali.md)、[故障排查](how-to/troubleshoot.md) |
| 开发者 | [原理解释](explanation/README.md) → [仓库地图](reference/repository-map.md) → [开发与扩展](how-to/develop-and-extend.md) → [贡献指南](../CONTRIBUTING.md) |
| 能力扩展开发者 | [能力与环境](reference/capabilities-and-environments.md) → [Capability Pack SDK](design/capability-pack-sdk.md) → [可执行合同](runtime-v3-contracts/README.md) |
| 贡献者 | [贡献指南](../CONTRIBUTING.md) → [维护仓库](how-to/maintain-repository.md) → [测试与发布门禁](reference/testing-and-release-gates.md) |
| 维护者/发布者 | [版本与发布](how-to/release-and-versioning.md) → [决策索引](decisions/README.md) → [当前路线](design/r0-implementation-roadmap.md) → [收口账本](audit/runtime-v3-closure-ledger.md) |
| AI 开发 Agent | [AGENTS.md](../AGENTS.md) → [总体设计与验收规范](design/runtime-v3-authoritative-design.md) → 可执行合同 → 当前路线 → 收口账本 |

## 按任务

| 我要做什么 | 从这里进入 |
| --- | --- |
| 了解产品是什么、能做什么、限制是什么 | [产品概览](product/overview.md) · [能力现状](product/capabilities.md) · [限制与边界](product/limitations.md) |
| 从零启动并完成首个 Run | [首次本地启动](tutorials/README.md) |
| 用便携包跑通首个 headless benchmark | [运行第一个 Headless Benchmark](tutorials/run-first-headless-benchmark.md) |
| 安装依赖、构建 Web、构建 wheel | [安装、构建与运行](how-to/install-build-and-run.md) |
| 配置模型供应商、模型和预算 | [配置模型与预算](how-to/configure-models-and-budgets.md) |
| 配置本地、SSH VM、Docker 或 MCP | [配置执行环境](how-to/configure-execution-environments.md) |
| 创建项目、上传材料或连接 Git | [管理项目、材料与会话](how-to/manage-projects-materials-and-sessions.md) |
| 启动、暂停、恢复、补预算或取消任务 | [运行、监控与恢复任务](how-to/run-monitor-and-recover-tasks.md) |
| 打包并运行 TSecBench 托管评测 | [运行 TSecBench 托管评测](how-to/run-tsecbench-evaluation.md) |
| 配置 Knowledge 或长期记忆 | [配置知识库与长期记忆](how-to/configure-knowledge-and-memory.md) |
| 解决问题或收集诊断材料 | [诊断与故障排查](how-to/troubleshoot.md) |
| 部署、升级或清理 Kali 主机 | [部署并运维 Kali 服务](how-to/deploy-and-operate-kali.md) |
| 运行测试、完整门禁或 holdout | [测试与发布门禁](reference/testing-and-release-gates.md) |
| 开发能力包、外部 CLI/MCP 或 Adapter | [开发与扩展](how-to/develop-and-extend.md) |
| 查询 CLI、配置路径、API 或事件 | [参考资料](reference/README.md) |
| 理解架构、证据或安全模型 | [原理解释](explanation/README.md) |
| 查看版本、分支、标签和同步规则 | [版本与发布](how-to/release-and-versioning.md) |

## 文档体系

### 产品与用户文档（Diátaxis）

| 类型 | 目录 | 目的 | 典型内容 |
| --- | --- | --- | --- |
| 教程 | [tutorials/](tutorials/README.md) | 学习 | 从零到第一次成功使用 |
| 操作指南 | [how-to/](how-to/README.md) | 完成具体任务 | 安装、配置、运行、部署、恢复、清理 |
| 参考资料 | [reference/](reference/README.md) | 查询事实 | CLI、配置、API、能力、门禁、术语 |
| 原理解释 | [explanation/](explanation/README.md) | 理解设计 | 架构、权威、上下文、证据、安全 |

### 工程权威与历史资料

| 目录 | 唯一职责 | 更新规则 |
| --- | --- | --- |
| [product/](product/README.md) | 产品定位、用户场景、能力现状与明确限制 | 与已实现代码和产品行为同步 |
| [design/](design/README.md) | [总体设计与验收规范](design/runtime-v3-authoritative-design.md)、模块设计、产品蓝图、当前路线和设计决策 | 只保存当前有效设计；不追加日期化流水 |
| [runtime-v3-contracts/](runtime-v3-contracts/README.md) | 可执行合同、API/事件/证明/上下文/交付约束和 requirement ledger | 合同变化必须同步测试与迁移说明 |
| [decisions/](decisions/README.md) | 已冻结架构/产品决策的索引与新增决策规则 | 指向唯一权威，不复制正文 |
| [audit/](audit/README.md) | 提交号、门禁计数、Kali 回读、live 证据、失败与修复记录 | 唯一可追加历史证据的区域 |
| [assets/](assets/) | README 和文档引用图片 | 只保留真实、受控且无敏感信息的媒体 |

常用入口： [总体设计与验收规范](design/runtime-v3-authoritative-design.md)、
[当前路线](design/r0-implementation-roadmap.md)、[决策索引](decisions/README.md)、
[Runtime V3 ADR](runtime-v3-contracts/29-runtime-v3-adr.md)、
[收口账本](audit/runtime-v3-closure-ledger.md)。

## 资料分类与边界

- **产品公开资料**：根 README、`docs/product/`、四个 Diátaxis 目录、公开架构、贡献与安全策略；随产品源码维护。
- **工程内部资料**：`docs/design/`、`docs/runtime-v3-contracts/`、`docs/audit/`；记录当前设计、合同和验收证据。
- **临时运行产物**：`runtime/`、`.tmp/`、`artifacts/`、`output/`、构建缓存、日志和个人配置；不提交 Git，不当作文档。
- **本机历史归档**：`ref/` 被 Git 忽略，用于旧版本和临时研究，不被产品代码或正式文档引用。

若未来拆分公开与私有仓库，应移动内部研究/审计资料而不是创建一条公开分支保存秘密；移动前必须检查 Git 历史、
旧标签、凭据、私有地址、第三方资料、许可证与构建产物。

## 文档维护规则

1. 先判断内容是教程、操作指南、参考资料还是原理解释，再选择目录；不把开发日志或临时计划放进四类用户文档。
2. 稳定事实只在拥有者文档完整维护，其他页面用摘要和链接引用。
3. 历史有效信息归档而非直接删除；已被替代的设计在审计或决策记录中说明替代关系。
4. 所有活动 Markdown 都必须可从索引抵达、本地链接可解析、无 TODO 占位稿。
5. 每次文档变更运行：

```bash
python -m pytest tests/unit/test_docs_layout.py -q
```

语言策略：当前产品界面支持中文/英文；仓库核心文档以简体中文维护，根 `README.md` / `README.en.md` 提供双向入口。若后续正式开源，
优先同步用户入门、安装、配置、故障排查与升级迁移，不机械翻译内部审计资料。
