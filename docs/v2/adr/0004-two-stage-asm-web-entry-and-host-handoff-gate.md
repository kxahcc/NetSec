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
- 默认 `handoffs:preview` 与 `host-runs:prepare` 必须要求所选目标已经被最新 Web surface assessment 覆盖。
- V1 legacy 和 `present` 保持稳定；如需要纯 IP 控制组或实验兼容，走 V1 legacy 或未来显式人工 override，不让 V2 默认路径绕过 Stage 1。

当前实现已在控制面落下第一版硬边界：`web-surface:probe` 记录实际覆盖的 `asset_ids`；`handoffs:preview` 和 `host-runs:prepare` 在选择 Host 目标前检查 assessment 覆盖范围。被 profile/配额截断而未实际评估的资产不能进入 Stage 2。

## 理由

真实外部入口中 Web/API/管理入口/云暴露面占比高，直接从 IP 进入端口扫描和利用会让 V2 退化成 V1 harness 的包装层。两阶段门控能让模型先获得更完整的资产上下文，再选择是否进入深度主机/服务验证，也能把用户确认、ScopeGuard、Evidence 和 Skill 推荐放在正确的节点上。

## 后果

- Operator 必须先完成资产审批和 Web surface assessment，才能在 V2 默认入口准备 Host run。
- Web UI 的验收重点从单点 API 调用转向完整外部入口链路。
- Knowledge/RAG、Skill 推荐和多 Agent 状态图都应围绕两阶段流程设计，避免把所有工具与知识一次性塞给模型。
- 后续需要实现证据文件落盘、Web/API/路径/登录/后台/云暴露面更丰富的结构化输出，以及 V1 checkpoint/evidence 回传，才能完成 Beta 级闭环。
