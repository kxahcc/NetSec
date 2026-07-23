# ADR-0004：两阶段 ASM/Web 入口与 Host handoff 门控

状态：ACCEPTED  
日期：2026-07-21

## 背景

V1 的强项是已确认授权 IP/Host 后的端口、服务、漏洞假设、PoC、Command Primitive 和 L4/L5 证明。V2 的目标不是把这条链路前面简单加一个域名输入框，而是补齐真实红队外部入口阶段：子域与外部资产发现、归属判断、CDN/WAF/共享 IP/第三方 SaaS 判断、Web/API 攻击面识别、管理入口与暴露面发现，以及非破坏性 Web 安全候选验证。

用户明确要求 V2 更接近成熟红队/ASM + Pentest Agent 平台，后续可从 Web UI 验证完整流程：域名输入 → 资产发现 → Web 攻击面 → 用户确认 → Web 安全候选 → 选择目标 → Host Agent 深测。

## 决策

V2 默认业务路径采用“两阶段门控”：

- Stage 1 `Web Asset Intelligence Agent` 是默认入口，负责外部资产发现、资产归一化、归属/边界判断、Web/API surface、安全候选和推荐路径。
- Stage 1 主动动作必须先经过资产审批和配额检查；Web Agent 默认只做非破坏性验证。
- Stage 2 `Host Pentest Agent` 只接收用户批准后的目标。
- 域名、组织、CIDR、ASN、URL、Web/API/后台路径等外部入口默认由 LLM/Supervisor 推荐进入 Stage 1；明确 IP、IP:port、host:port 或具体 service 可以在用户批准后直接进入 Stage 2 Host review/handoff。
- `handoffs:preview` 与 `host-runs:prepare` 使用 Stage2-ready 检查：Web/domain/URL 资产需要被最新 Web surface assessment 覆盖；direct IP/service 资产只要求目标来自用户输入或批准集合，并保持 IP/host/port 目标锁定。
- `present` 保持 legacy 输出语义冻结；V2 Host 主路径可以继续改良工具、上下文、Knowledge/Skill 和框架化状态，不把 V1 旧实现当作不可修改的旁路。

当前实现已在控制面落下第一版边界：`web-surface:probe` 记录实际覆盖的 `asset_ids`；`handoffs:preview` 和 `host-runs:prepare` 在选择 Host 目标前检查 assessment 覆盖范围或 direct Host target 资格。被 profile/配额截断而未实际评估的 Web/domain 资产不能进入 Stage 2；已批准 direct IP/service 资产不因缺少 Web assessment 被阻断。

## 理由

真实外部入口中 Web/API/管理入口/云暴露面占比高，域名/组织/CIDR/ASN 这类入口需要先做资产归属和 Web/ASM 建模，才能让模型获得足够上下文并减少越界、误扫和无用功。明确 IP/IP:port/service 则语义上已经是具体授权目标，强制补 Web assessment 会削弱系统可用性。新的门控把智能判断交给 LLM/Supervisor，把平台确定性职责收敛到目标锁定、批准状态、证据和审计上。

## 后果

- Operator 对 Web/domain/URL 目标需要先完成资产审批和 Web surface assessment，才能准备 Host run；对明确 direct IP/service 目标完成批准后即可准备 Host review/handoff。
- Web UI 的验收重点从单点 API 调用转向完整外部入口链路。
- Knowledge/RAG、Skill 推荐和多 Agent 状态图都应围绕两阶段流程设计，避免把所有工具与知识一次性塞给模型。
- 后续需要实现证据文件落盘、Web/API/路径/登录/后台/云暴露面更丰富的结构化输出，以及 V1 checkpoint/evidence 回传，才能完成 Beta 级闭环。
