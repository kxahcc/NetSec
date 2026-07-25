# ADR-0005: Agent Cockpit 自然语言启动入口

日期：2026-07-22

## 决策

V2 增加一等控制面能力 `Operator Intake / Agent Cockpit`。用户可以用自然语言输入域名、CIDR、ASN、URL、IP 或 host:port，系统先生成可审查的启动计划，再由用户确认创建 Engagement。

该能力不是前端表单辅助，而是后端稳定契约：

- `POST /operator-intake:plan`：只生成计划，不落库、不执行目标侧工具。
- `POST /operator-intake:commit`：确认后创建 Engagement，并可把明确输入的 URL/IP/service 写入 candidate assets。

所有 candidate assets 仍必须经过 Scope/资产审批和后续阶段门控，不能因为来自自然语言入口而直接进入主动扫描或 Host Pentest。

## 原因

成熟 Agent 产品不能要求用户一开始就理解内部阶段和字段。入口需要像 PentAGI/Codex 式对话一样，让用户说“测这个域名/网段/URL/IP”，系统自动判断：

- 从 Web Asset Intelligence 还是 Host Pentest review 起步；
- ScopePolicySnapshot 如何生成；
- 是否需要被动发现、Web surface、Skill 推荐、Knowledge/RAG、`direct_http` 网络上下文；
- 哪些用户确认点必须先完成；
- 当前模型/知识库/Skill/search 是否已经准备好。

## 设计边界

- Intake Planner 默认使用本地结构化解析，可替换为 LLM planner backend；外部契约保持不变。
- Planner 只规划，不执行目标侧动作。
- Commit 只创建 Engagement 和 candidate assets，不自动 approve。
- 联网在本阶段作为 Knowledge Gateway 的 `direct_http` 内置能力，不要求搜索 API；网络内容始终按不可信引用处理。
- 上下文缓存、token 策略、Skill/Knowledge 默认开关进入计划结果，供 UI 与后续 Agent runtime 使用。

## 当前实现

- 新增 `services/api/netsec_control_plane/operator_intake.py`。
- 新增 API：
  - `/operator-intake:plan`
  - `/operator-intake:commit`
- React Operator Console 顶部新增 `Agent Cockpit`：
  - 自然语言任务输入；
  - start phase / risk / autonomy / search / skill / cache 配置；
  - inferred targets、operator decisions、next actions、runtime/token policy 展示；
  - 确认创建 Engagement 并 seed candidate assets。
- 新增契约测试覆盖 URL/Web 入口和直接 IP:port 入口。

## 后续

- 将 Planner backend 做成可插拔：rule-first、LLM-assisted、LangGraph/Supervisor backend。
- 接入并校准 Knowledge Gateway `direct_http` 联网质量。
- 将用户和 Agent 对话历史持久化为 conversation turns，并与 Engagement event stream 关联。
- 在 Agent runtime 中使用 intake 的 cache key、token policy 和 start phase hint。
