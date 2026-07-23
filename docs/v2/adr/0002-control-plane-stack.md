# ADR-0002: NetSec V2 控制面技术栈

状态：ACCEPTED  
日期：2026-07-21

## 背景

V2 需要成熟 Web 控制面、实时事件、PostgreSQL/pgvector Knowledge、版本化 contracts、Agent 调度、V1 adapter 和本地部署体验。现有仓库是 Python 项目，V1 也在 Python 中实现。用户要求参考 PentAGI/Strix/PentestAgent 的成熟实现，但最终形成 NetSec 自己的系统。

## 决策

首发 V2 控制面采用：

| 层 | 选择 | 说明 |
| --- | --- | --- |
| API | Python FastAPI | 与现有 V1 Python 代码、agent service、tests 保持一致 |
| 数据契约 | Pydantic v2 + JSON Schema | 统一 API、Agent、UI、事件和测试 fixture |
| 数据库 | PostgreSQL + pgvector | Engagement、资产、事件、证据引用、Knowledge、Skill、runs 的生产存储 |
| Migration | Alembic | 版本化 schema，便于 alpha/beta/rc 演进 |
| 实时事件 | append-only event table + SSE/WebSocket | 先满足 Web UI 实时流和恢复审计；后续可加 GraphQL subscriptions |
| Web UI | React + Vite + TypeScript | 借鉴 PentAGI 控制面体验，形成 NetSec 一方界面 |
| UI 数据层 | TanStack Query + typed contracts | 支撑资产表、图、审批、runs、Knowledge、Skill 管理 |
| 图展示 | React Flow 或 Cytoscape | 资产关系图和两阶段 Agent 流程图 |
| Agent 编排 | LangGraph | Supervisor、Web Asset workers、Host Pentest 阶段图、Knowledge/Skill/Evidence 协调 |
| LLM 路由 | 现有 provider factory + LiteLLM 可选适配 | 保留 DeepSeek/Ollama，支持角色级 provider/model/budget/fallback |
| 观测 | OpenTelemetry + Langfuse 可选 | P8 硬化阶段接入，不阻塞早期功能 |

## 约束

- FastAPI/React 是 NetSec 自己的控制面，不从 PentAGI 直接搬运整套 backend/frontend。
- Stage 1 Web Asset Agent 只能注册非破坏性工具。
- Host Pentest 是 V2 系统的 Stage 2，可逐步迁移为 LangGraph-backed Host stage；只冻结 `present` legacy 输出语义。
- 所有跨服务输入输出必须先落 `packages/contracts`。
- 默认只绑定 `127.0.0.1`；非回环访问必须启用认证。

## 影响

优点：

- 与当前 Python V1 代码最容易集成。
- Pydantic/JSON Schema 能让 UI、API、Agent 和测试共享契约。
- LangGraph 能把多 Agent 状态机显式化，降低手写 orchestrator 复杂度。
- React/Vite 适合做操作型 Web 控制台。

代价：

- 与 PentAGI 的 Go/GraphQL 代码不能直接复用，需要选择性借鉴。
- 早期要先补齐 API、DB、event 和 UI 基线。
- GraphQL 若成为强需求，需要在 REST/SSE 稳定后作为兼容层增加。
