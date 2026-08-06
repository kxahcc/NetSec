# NetSec Agent V2

NetSec Agent V2 是一个面向授权安全测试的 Web Agent 平台。它把自然语言任务、资产发现、Web 攻击面分析、主机漏洞验证、人工审核、证据判定、报告与测试经验沉淀组织成一条可规划、可执行、可恢复、可追溯的测试工作流。

大模型负责规划、工具选择、观察分析和路径修正；LangGraph 负责持久状态与人工中断；Scope、Policy、工具运行时、Evidence Judge、动作治理与授权边界（RoE）负责确定性安全约束。系统只用于自有资产、明确授权目标、靶场和安全研发环境，不要对未授权目标运行本系统。

## 核心能力

- **自然语言入口与 Plan-then-Execute**：用一句话描述授权目标和测试意图，系统先产出结构化执行步骤链（Scope 确认 → 资产发现 → Web 攻击面 → 验证 → 摘要 → Host 交接 → 深测 → 报告），运行中追加或纠正指令会重新做意图识别，新目标必须经过确认卡进入范围。
- **资产攻击面识别（Stage 1）**：从域名、URL、CIDR 或 ASN 出发，完成子域/资产被动发现、DNS 与归属边界分析、Web/API 攻击面评估，输出候选漏洞通道（SQLi、XSS、命令注入、SSRF、开放重定向、上传等）、覆盖状态、关联簇与攻击路径假设；候选资产默认按 Scope 自动批准，可关闭后逐个审核。
- **主机深测（Stage 2）**：双入口（Web 攻击通道主线 + 直接 IP/服务主线）最终汇合到服务器侧 proof-loop（PoC → Command Primitive → L4 → L5），支持跨主机攻击链编排（顺序门禁、证据继承、产物传递、回滚）与结构化转向；高风险动作始终经过人工门禁。
- **通道级测试状态（ChannelTestJournal + FADE）**：每个攻击通道持久记录尝试历史、失败归因、证据、结论与下一步；难度信号（水平线、证据置信、上下文负载、历史成功率）与共享 blocker 汇总让 Planner 避免重复失败并优先高价值通道。
- **验证独立于模型**：双通道 Canary（≥2 独立通道或 OOB 回调才确认）、Evidence Judge 结构化差分与 artifact 独立复核、PoC 契约（显式输入与成功判据）共同防止假阳性；模型自述不构成证据。
- **Burp 形态 Web 流量 harness**：语义化流量 journal（参数/Cookie/认证/WAF 标记/插入点）、Repeater 请求编辑重放、Intruder 差分模糊测试（状态码/长度/正则/时间窗/布尔差分），全部与通道状态自动归因。
- **挑战感知浏览器 harness**：浏览器会话持久化与 Cookie 复用、瑞数/Cloudflare/Akamai/AWS WAF/验证码挑战识别与解决、SPA 路由/DOM/API 快照、页面内 JS 执行（evaluate）。
- **指纹 → CVE 情报闭环**：指纹识别后自动查询内置 CVE 情报（cve MCP/知识库可挂接），已知漏洞候选进入验证队列。
- **动作治理与授权边界**：0–4 破坏性指数、补偿动作登记、执行/回滚审计、Rules of Engagement（范围/方法/破坏上限/认证与 canary 许可），越界动作在平台层拒绝。
- **阶段质量门**：资产 → 通道 → 验证 → PoC → 报告每个阶段都有显式证据/覆盖率判据，不满足则停留在本阶段修复。
- **动态多 Agent 协作与子 Agent 一致性**：Supervisor 可拆出继承授权范围的专家子 Agent，消息中断、等待释放租约、并行 Worker 有界执行；子 Agent 生命周期一致性（悬空、消息投递到未知对象）可自动检查。
- **知识、技能、MCP 分工**：Knowledge（向量 + BM25 + 知识图谱混合检索）提供可引用背景，Skills 提供可复用方法（含 WAF/验证码/凭据泄露/SPA 映射等实战 Skill），MCP 以服务器级审批接入外部能力；使用度遥测与上下文内 skill 推荐保证机制真正被使用。
- **学习闭环**：失败归因跨通道聚合 → skill 推荐/队列 → 复用蒸馏管线生成草稿 → 审核入库，经验跨任务沉淀。
- **全过程可观测**：模型分析、工具调用、实际命令、结果预览、证据判定、人工确认统一呈现在时间线中；运行统计（阶段漏斗、按来源工具使用、难度分布）可查。
- **长任务可靠**：暂停、继续、Checkpoint 恢复与分支对比；控制面重启后从事件流和 LangGraph checkpoint 恢复任务，不重复已完成探测。
- **出网回调验证（OOB）**：内置 HTTP 与 DNS 双通道交互监听器，盲注、SSRF、盲 XSS、XXE 外带、命令注入出网等盲漏洞可取得决定性回调证据。

## 工作方式

系统把一次安全测试组织为两阶段流程：

```text
输入授权目标
  -> 规划与 Scope 确认
  -> Stage 1 资产攻击面识别（发现 -> Web/API 评估 -> 摘要与攻击路径）
  -> 选择目标并交接（Web 通道 / 直接 IP 服务）
  -> Stage 2 深测（通道验证 -> PoC -> 主机 proof-loop -> 跨主机攻击链）
  -> 报告与经验沉淀
```

每个关键节点都由大模型决策、确定性策略约束、人工门禁复核，并持续写入持久状态，因此既具备 Agent 的自主性，又保留安全测试要求的可控性与可审计性。

## 架构概览

```mermaid
flowchart LR
    Web[Web 控制台<br/>会话/资产/Host/报告/设置/深测看板]
    API[FastAPI 控制面]
    Graph[LangGraph 状态机<br/>Stage1 + Stage2 子图]
    Worker[Agent Worker<br/>LiteLLM 模型路由 + Tool Runtime + MCP]
    State[通道状态/Canary/流量/Browser/PoC/治理/遥测]
    DB[(PostgreSQL / SQLite)]
    KB[知识栈<br/>pgvector + OpenSearch + Neo4j + TEI]
    Web --> API
    API --> Graph
    Graph --> Worker
    Worker --> API
    API --> State
    API --> DB
    API --> KB
```

## 部署与使用

系统面向 Kali 单机环境部署。完整安装、数据初始化与验收步骤见 [Kali 部署与人工验证指南](docs/Kali部署与人工验证指南.md)，日常操作见 [用户使用手册](docs/NetSec%20Agent%20V2用户使用手册.md)，设计与原理见 [系统设计白皮书](docs/NetSec%20Agent%20V2系统设计白皮书.md)。

## 文档

- [系统说明](docs/NetSec%20Agent%20V2系统说明.md)：产品定位、核心概念与系统组成
- [系统设计白皮书](docs/NetSec%20Agent%20V2系统设计白皮书.md)：设计目标、架构与实现原理
- [用户使用手册](docs/NetSec%20Agent%20V2用户使用手册.md)：Web 界面操作与任务流程
- [Kali 部署与人工验证指南](docs/Kali部署与人工验证指南.md)：环境部署、升级、运行维护与验收
- [能力增强路线图](docs/NetSec%20Agent%20V2能力增强路线图.md)：内部开发计划，随增强完成归档

## 界面预览

> 待补充：控制台总览、资产与 Web 攻击面、深测看板（ChannelGraph）、设置中心等截图。

## 安全声明

本系统是安全测试工具，使用前必须确认目标已获得明确授权。系统内置 Scope、风险模式、Rules of Engagement、破坏性分级与人工门禁，但工具的最终使用者仍应对其行为负全部责任。不得在未经授权的目标上使用本系统，也不得把 Knowledge 检索结果当作漏洞成立的现场证据。
