# ADR-0008：LLM-first Agent 决策边界

日期：2026-07-23  
状态：ACCEPTED

## 背景

V2 的目标是成熟的智能 Agent 平台，而不是由大量硬编码规则伪装成 Agent 的流程系统。用户明确要求：系统设计应服务于 LLM 更好地理解目标、规划路径、选择工具、修复失败并推进状态；确定性代码只应承担稳定基础设施职责。

同时，V2 需要支持不同入口：

- 根域名、组织、CIDR、ASN：通常进入 Web/ASM 资产发现主线。
- URL、Web/API/后台/路径：通常进入 Web surface assessment。
- 明确 IP、IP:port、IP:port/service：可以直接进入 Stage 2 Host Pentest review/handoff，等价于已知授权目标深测入口。

## 决策

1. Operator Intake 采用 LLM-first structured routing。
   - Supervisor 模型根据自然语言、目标形态、端口/服务、风险意图和上下文判断起点。
   - 输出必须符合 `netsec.agent_intake_route/1` 契约。
   - deterministic extractor 只作为模型不可用、模型输出无效、离线测试和目标规范化 fallback。

2. 系统不把业务路径判断固化为主要决策源。
   - LLM/Agent 负责路径规划、下一步选择、工具组合、Skill 选择、失败修复策略和是否分叉。
   - 平台负责 schema 校验、ScopePolicySnapshot、target-lock、证据等级、工具参数约束、状态持久化、上下文压缩、成本预算、审计和恢复。
   - 该边界适用于 Operator Intake、Web Asset Intelligence、Host Pentest、Knowledge/RAG、Skill lifecycle、Tool Runtime、Evidence Judge 和 Recovery 全链路。

3. Direct Host 是一等入口。
   - 已批准的 `ip` / `service` 资产属于 Stage2-ready，不强制先完成 Web surface assessment。
   - Web/domain/URL 类资产仍需要 Web surface coverage 或用户进一步选择明确 Host/service 目标。
   - 最小硬边界是 target-lock：执行不得漂移到用户未给定、未发现确认或未批准的域名/IP/服务。

4. Runtime worker plan 只呈现状态空间，不替模型做最终路径选择。
   - Web worker、Host handoff worker、Knowledge/Skill worker、Evidence Judge worker 都作为候选能力暴露给 Supervisor。
   - 哪个 worker 先执行、是否跳过 Web、是否补充知识或加载 Skill，由 LLM 在 LangGraph 状态中决策。

## 后果

- Windows/offline 开发仍可依靠 deterministic fallback 验证流程骨架。
- Kali/真实模型部署时，入口识别与路径选择默认由配置的 Supervisor 模型驱动。
- direct IP/service 不再被旧的 Web assessment gate 卡住。
- 后续迁移应继续把手写 Agent loop、规则式任务推进和硬 prompt 限制迁入 LangGraph/LangChain 节点与可审计上下文工具，而不是继续扩大规则树。
