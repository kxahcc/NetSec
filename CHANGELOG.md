# Changelog

本文件记录面向用户的产品版本与重要兼容性变化，格式参考 Keep a Changelog。实现细节与门禁证据在
`docs/audit/runtime-v3-closure-ledger.md`。

## [Unreleased]

## [3.1.5] - 2026-12-31

### Added

- 项目列表、项目选择器、Agent 会话与专业任务会话统一支持搜索、排序和删除管理；项目上下文选择器
  同时提供排序、项目元数据与就地删除，删除操作采用保留运行、证据和报告审计历史的软删除。
- Headless challenge 可通过 `publication` 或 `--publish-home` 登记到控制面同一 RuntimeHome；
  项目、工作会话、Run 与产物在浏览器中同步可见，控制面恢复线程不会重复执行外部 headless Run。
- Headless `competition` 增加 `--benchmark suite.yaml`：从本地或 HTTP 题目目录展开每题独立的
  Competition Session，按声明式首匹配规则把题目路由到专业 Role 与领域能力包，复用既有并行调度、
  `adaptive_shared` 预算池和可选模型 director；支持外部完成状态对账与终态靶场幂等关闭。
- Benchmark Suite 可选模型辅助角色路由：对 `g-06` 等不透明题号读取有界题目描述后，仅从操作员
  声明的路由 ID 中选择专业 Role；未知/重复/缺失选择逐项回退确定性规则，规划实际 Token/费用
  从整套预算扣除并记录在 `role-plan.json`，不能改变权限或预算。
- TSecBench 模板增加挑战级 Suite 入口，提供专业 Role 路由、3 路并发上限、共享预算与模型
  director 示例；运行结果分别记录本地执行状态与平台官方完成/得分字段。

### Fixed

- 修复 headless 委派子 Agent 未共享 Run 执行预算账本和墙钟 Deadline 的问题；子 Agent 模型调用现在计入总预算并受同一硬上限约束。
- 统一 scheduler、角色规划器和 brief 规划器的 JSON 对象提取，容忍 Markdown 代码块与前后说明文字；Director 在大任务集上返回优先前缀并由平台确定性补齐，benchmark brief 的 Director 输出上限提升到 2048。
- 修复补预算恢复时 `budget_extensions.effective` 丢失未变更上限，以及延长 `max_steps` 后
  恢复内存 TaskSpec 与持久快照不一致导致的 `RunIdentityConflict`。
- Headless `run`、`resume` 与单任务 `competition` 增加显式补预算参数；恢复使用同一 Run/Session，
  并在模型上下文中明确提示预算已扩展、应继续当前工作而不是机械重复 finish。
- 预算 reserve 终止路径未写入 `violation` 时，持久预算投影会从最紧约束恢复
  `budget_exhausted_fields`，不再返回空列表。
- TSecBench 默认模板移除 `max_total_tokens`；长会话以 `max_cost_usd` 和
  `max_uncached_tokens` 为主预算，避免缓存的重复上下文提前耗尽累计 Token 配额。
- 修复项目/会话删除后当前选择与会话上下文不同步、快速选择器排序不刷新，以及删除当前项目后
  触发无效子资源刷新等前端状态问题。
- 修复多个 headless 子会话并发首次发布到同一 RuntimeHome 时的产品 schema 唯一键竞争和事件库
  `database is locked` 启动竞争；源码开发模式下子进程也会继承发布所需的服务包路径。
- 任务卡片、任务详情、Agent 实例树与运行摘要中的目标文本统一通过 Markdown 渲染，行内代码、
  列表和公式不再以原始反引号或纯文本显示。

## [3.1.1] - 2026-12-29

### Added

- 增加最小 headless benchmark 示例、本地精确 flag Evaluator、scripted 闭环与双 Session campaign smoke。
- 增加 TSecBench 便携评测模板与运行手册，覆盖 VPN 预检、动态 Scope、任务级环境变量、预算和外部评分对账。
- headless challenge 支持 `scope_targets` 与 `tool_env_allowlist`，可为 API 主机和 VPN/CIDR 靶场网段建立显式授权，并只向本地工具进程暴露显式列出的任务级变量。

### Fixed

- Headless Run 在终态 workspace 清理前，将合规的用户 Markdown 报告复制到 `artifacts/user-reports/` 并纳入 competition artifact 列表，避免中英文报告丢失。

## [3.1.0] - 2026-12-29

### Added

- 建立 Diátaxis 四类文档体系：教程、操作指南、参考资料、原理解释；
- 增加产品概览、能力现状、限制与边界以及架构/产品决策索引；
- 增加本地首次启动教程、安装构建、模型/预算、执行环境、项目材料、运行恢复、Knowledge、Kali 运维与故障排查指南；
- 增加 CLI、配置路径、HTTP API/事件、能力与环境、测试门禁、目录地图、术语表与文档系统参考；
- 增加根级 `README.en.md`、`CONTRIBUTING.md`、`SECURITY.md`、`VERSION`、`CHANGELOG.md` 与 Issue/PR 模板；
- README 使用当前 V3.1 真实浏览器截图展示 Agent 对话与配置中心，并加入语言切换、产品能力、快速开始、架构和文档导航；
- 增加文档索引、图片引用、孤页和链接完整性门禁，防止根目录文档污染和失效链接。
- 增加 docs-only CI 检查，并让完整 release/holdout 门禁按源码、配置、测试、版本、构建和发布标签范围触发。
- 完整/tag CI 增加 8 个 wheel、便携包和隔离 venv 安装后的 CLI 冒烟。
- 确定项目原创代码采用 Apache License 2.0，并通过 `NOTICE` 明确 CyberStrike 与 Trail of Bits 第三方 Skill 的许可证边界。
- Headless 与竞赛任务接入统一执行预算账本，支持成本、Token、工具调用硬上限及便携 provider 的 reviewed/explicit 定价；新增可并行的声明式 campaign、按 Agent 持久进展排序的公平波次调度与可恢复时间片，切片暂停不会提前放弃可解题。
- 为 headless campaign 增加可选的有界模型 director：模型依据持久进展摘要决定公平波次顺序与受限切片，平台保留未知 ID 纠正、公平补位、硬预算预留、确定性降级与逐波决策日志。
- campaign 新增显式 `adaptive_shared` 总预算池：按 max-min 公平起始额度冻结到各 Session，按真实持久进展自动/有条件续给 `budget_exhausted` 的同一 Run，并记录额度扩展、预算池余额、模型排序与停滞拒绝；静态预留模式保持兼容。
- 动态目标与外部 API 增加通用韧性边界：能力可声明有界重试、幂等与只读重试策略；超时或响应缺失后先对账，停止/重置后的旧端点不得继续使用；孤立靶场重置/重建与清理回读进入通用运行指导而不引入 benchmark 特判。
- Kali 控制面 watchdog 改为请求公开 `/health` 并做连续失败抑制，避免认证 401 误重启或瞬时抖动风暴，同时移除对默认凭据外部进程的管理。
- 任务目标输入上限从 10,000 提升到 32,000 字符，使包含完整平台 API 说明的自然语言启动提示可直接作为项目、Agent Chat 或 headless 任务目标，无需为单个评测平台增加内置 workflow。
- Run/Report/Project/Agent Chat、专业会话、对话线程、触发器、记忆审计、服务与 MCP 卡片增加摘要卡、详情抽屉、显式分页、筛选项和统一层级；确认发现、证据链与高基数列表不再整页展开，窄屏下避免隐藏横向滚动。
- 修复模型角色目录重复扫描项目根与 WorkSession 列表逐项目重复扫描 Run 的性能缺陷，Agent Chat 首次加载与模型状态接口在远端一致环境下保持可用响应。
- 证据、证明链、确认发现、产物预览与能力结果使用统一的可读展示：Markdown/KaTeX、受控行距、长内容折叠、高基数列表显式分页，并在下载前提供产物预览。
- 清除用户界面中的旧 `[REDACTED]` 占位、重复标签、原始能力 ID、内部提交 ID/哈希与脱敏边界字段；项目上下文首次加载显示同步态而不是误报无项目。
- 控制面系统状态补全知识嵌入模型、检索策略与向量后端字段，设置页不再出现 `undefined/-`，运行策略通知改为每页 8 条分页。

### Changed

- 将原 `docs/guides/` 与 `docs/deployment/` 内容迁移到 Diátaxis 对应目录并更新全部内部链接；
- 将根目录 `最终改进方案.md` 迁入 `docs/design/runtime-v3-authoritative-design.md`，更新所有合同、测试、门禁和引用；
- 删除过时的 V2 产品截图，替换为当前 V3.1 实际运行截图；
- 将 8 个分发单元、根包、运行时、应用、MCP 与便携包版本统一到 `3.1.0`，并修正 `agent.__version__` 残留的 `0.1.0`；
- 补齐设计/合同/审计索引，迁移历史验收材料到 `docs/audit/`，清理权威设计中的过时现状描述；
- 将测试通过数基线 ratchet 到当前真实结果，并将 holdout 通过数纳入门禁。
- 修复独立 wheel 漏声明 `cryptography`/`tenacity` 及未携带 runtime configs 与 Web dist 的发布缺陷。
- 重构根 README 为产品入口、版本状态、快速启动与文档导航。
- 增加性能回归测试，确保模型角色目录每次进程只发现一次项目根，并将 WorkSession 列表的 Run 投影合并为单次扫描。

### Compatibility

- 运行时合同与 API 路径保持 V3.0 兼容；
- `v3.1.0` 已完成最终 release gate、holdout、隔离分发安装、真实浏览器走查与远端 Kali 回读并通过 annotated tag 固结；`v3.0.0` 保持不变。

## [3.0.0] - 2026-12-15

### Stable Baseline

- 冻结 Runtime V3.0.0 稳定基线，标签 `v3.0.0` 不移动；
- 单一 V3 执行面、模型决策/平台权威分离、Capability Pack 与统一执行环境；
- 项目、WorkSession、Run、证据/判定/报告、Knowledge/长期记忆与单管理员认证收口；
- 多项目、多会话并发、预算耗尽后的同 Run 补充与恢复、远端 Kali workspace 回读；
- 单管理员本地认证替代多用户/RBAC；
- 完整 release gate、holdout、GitHub Actions `main`/`release/v3` 与 Kali 服务回读通过。

### Verification Boundary

- 已知可选能力缺失、外部平台/云/OSINT live 未配置和需要宿主管理员权限的清理项按边界记录；
- 未见集能力分数、外部 live 与可选重型工具不冒充已经验证；
- “稳定基线”表示当前已定义范围内无已知阻断缺陷，不表示对未知场景的数学式零缺陷保证。

