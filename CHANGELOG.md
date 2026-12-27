# Changelog

本文件记录面向用户的产品版本与重要兼容性变化，格式参考 Keep a Changelog。实现细节与门禁证据在
`docs/audit/runtime-v3-closure-ledger.md`。

## [Unreleased] - V3.1.0

### Added

- 建立 Diátaxis 四类文档体系：教程、操作指南、参考资料、原理解释；
- 增加本地首次启动教程、安装构建、模型/预算、执行环境、项目材料、运行恢复、Knowledge、Kali 运维与故障排查指南；
- 增加 CLI、配置路径、HTTP API/事件、能力与环境、测试门禁、目录地图、术语表与文档系统参考；
- 增加根级 `CONTRIBUTING.md`、`SECURITY.md`、`VERSION` 与 `CHANGELOG.md`；
- 增加文档索引与链接完整性门禁，防止根目录文档污染和失效链接。

### Changed

- 将原 `docs/guides/` 与 `docs/deployment/` 内容迁移到 Diátaxis 对应目录并更新全部内部链接；
- 将 8 个分发单元、根包和应用/便携包版本统一到 `3.1.0`，修正此前代码版本仍为 `0.1.0` 的发布元数据不一致；
- 重构根 README 为产品入口、版本状态、快速启动与文档导航。

### Compatibility

- 运行时合同与 API 路径保持 V3.0 兼容；
- V3.1 尚未发布标签，正式发布需通过完整 release gate、holdout、Kali 回读与 GitHub Actions。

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

