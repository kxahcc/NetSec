# ADR-0001: 一方控制面与选择性 upstream 复用

状态：ACCEPTED  
日期：2026-07-21

## 背景

V2 需要从 V1 的单目标 Host Pentest harness 扩展为成熟产品：增加 Web Asset Intelligence Agent、Knowledge/RAG、联网、Skill、多 Agent、Web UI、统一证据与报告。用户明确要求参考 PentAGI、Strix、PentestAgent 等开源项目，但最终形成 NetSec 自己的系统，不直接把某个开源系统完整 fork/rebrand 成最终产品。

## 决策

NetSec V2 建立一方 Control Plane 和一方业务服务。PentAGI、Strix、PentestAgent 作为架构参考和选择性代码来源：

| 项目 | 参考内容 | 决策 |
| --- | --- | --- |
| PentAGI | React 控制面、GraphQL/实时事件、PostgreSQL/pgvector、Knowledge、搜索、观测、Docker | 参考产品和架构模式，选择性复用可分离实现；不完整引入 |
| Strix | Python Web Agent、sandbox、Agent graph、Markdown Skills、Web 工具链 | 作为 Web Asset Agent 和 Skill 系统主要参考；优先通过适配/依赖，必要时最小文件级复用 |
| PentestAgent | MCP 子 Agent、worker pool、RAG 工具筛选、conversation fork | 参考多 Agent 交互和 MCP 隔离模式；生产 Knowledge 不采用其内存 RAG |

所有复制或改写 upstream 文件必须在 `THIRD_PARTY_NOTICES.md` 和 `docs/v2/upstream-manifest.md` 中登记来源、commit、license、目标路径、用途和本地修改。未登记不得合入。

## 影响

优点：

- 最终产品拥有清晰的 NetSec 架构和代码边界。
- V1 可通过 adapter 稳定接入，不被控制面重构牵连。
- upstream 升级与许可证风险可追踪。
- Web Asset Agent、Knowledge、Skill 和 UI 可按 NetSec 的证据与安全边界设计。

代价：

- 初期需要先建立 contracts、API 和 UI 骨架，速度慢于直接 fork。
- 每次选择性复用都要维护 manifest 与 patch 说明。
- 需要为控制面技术栈另行做 ADR。

## 后续

1. 完成 control plane 技术栈 ADR。
2. 完成 `packages/contracts` v1 schema。
3. 在引入任何 upstream 文件前更新 manifest 和 NOTICE。

