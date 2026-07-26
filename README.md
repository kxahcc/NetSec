# NetSec Agent 系统说明

- [系统设计白皮书](./docs/系统设计白皮书.md)
- [用户使用手册](./docs/用户使用手册.md)
- [kali部署准备.md](./docs/Kali开发环境准备.md)
- [测试靶机部署](./docs/Windows靶机服务部署指南)

## 1. 系统定位

NetSec Agent 是一个大模型驱动的自动化渗透测试原型系统。它在让 AI 调用更多安全工具的基础上，让 AI 具备接近真实渗透工程师的工作方式：读懂扫描结果、分析服务与攻击面、提出漏洞假设、选择验证策略、调试 PoC、处理执行失败，并根据新证据持续调整下一步。

系统的基本分工是：

> **AI 负责认知与执行，用户掌握关键决策权，系统守住授权和安全边界。**

因此，NetSec Agent 不是固定流程的漏洞扫描器，也不是缺少约束的聊天式命令执行器，而是一个能够自主推进、受控执行、严格留证并可恢复运行的端到端的智能渗透测试系统。

## 2. 核心特点

### LLM 驱动的动态决策

模型根据当前目标、服务指纹、工具反馈和历史状态动态决定下一步。系统不使用“端口号对应固定 CVE”或“看到某个字符串就执行某个 exploit”的硬编码捷径；遇到执行错误时，模型会根据失败原因修复参数、脚本或验证方法后继续推进。

### 多角色与子 Agent 协作

当前采用“单主模型 + 专职分析角色 + 结构化状态机”。侦察、漏洞分析、PoC/利用、证据判定、流程纠偏和用户交互各有明确职责，未来可进一步拆分为多模型或多进程 Agent。

### 攻击链与 TTP 状态驱动

每个开放服务都有独立生命周期。系统结合 ATT&CK/TTP playbook、漏洞假设和 AttackWorkOrder，持续判断当前应补扫描、补指纹、验证漏洞、修复 PoC，还是推进 Command Primitive、反馈型控制或影响证明。

### 成熟工具与自定义 PoC 并用

系统可以调用 Nmap、Nuclei、Metasploit、WhatWeb、httpx、SMB/Windows 工具等成熟能力，也支持模型编写临时 helper、启动 listener、构造 payload、修复依赖和迭代 PoC。工具作为可动态组合的能力资源，由模型根据状态与证据灵活编排。

### 证据优先

漏洞结论由当前运行中的目标侧输出、callback、readback、session 或 before/after 证据支撑。Banner 和 `attempted` 记录发现或尝试状态，RCE 结论需要目标侧命令执行证据；盲命令执行与反馈型控制独立判定。原始输出会独立保存，由静态 parser 和 LLM 分析角色共同提取事实。

### 自主但受控

模型可以提出扫描、漏洞验证、RCE、session 或影响测试，但 ScopeGuard、PolicyEngine、风险模式、denylist 和 Human Gate 决定动作是否允许执行。高危操作会在关键节点暂停，由用户选择攻击面、控制方向或影响目标。

### 可恢复、可分叉、可复盘

运行状态、证据、对话、人工选择和 Metasploit session 都会持久化。操作者可以在关键 checkpoint 暂停、恢复或选择另一条攻击路径，而不覆盖原有证据。

## 3. 总体工作方式

![NetSec Agent 系统架构](./docs/netsec-agent-architecture.png)

系统通过持续反馈的智能闭环运行：

```text
扫描与工具反馈
  -> AI 理解当前环境
  -> 形成漏洞假设与攻击路径
  -> 选择成熟工具或生成 PoC
  -> 在安全策略内执行
  -> 分析目标侧证据与失败原因
  -> 更新状态并决定下一步
```

成熟工具、Metasploit、临时脚本、持久 Kali Shell 和目标验证命令都通过统一执行通道运行。系统在后台负责目标范围检查、风险判断、证据保存、状态更新和人工门控，AI 不需要绕过框架才能完成复杂验证。

## 4. 从扫描到控制或影响

一次典型任务按证据动态推进：

1. **确认目标与授权范围**：只允许在用户明确授权的隔离实验室中运行。
2. **完成扫描与服务理解**：发现主机、端口、版本、Web 技术栈和协议能力，并主动补齐覆盖缺口。
3. **形成漏洞假设**：结合真实指纹、CVE/TTP 知识和已有经验生成候选攻击面。
4. **验证攻击面**：通过 scanner、Metasploit check、成熟模块或最小 PoC 判断漏洞是否值得继续打通。
5. **建立执行证明**：准备 listener、payload 或 helper，观察 lookup、fetch、callback、readback、远程输出或 session。
6. **验证控制或影响**：确认反馈型控制能力，或在已有 blind command primitive 时验证可观测影响。
7. **生成可复盘结果**：报告漏洞、证据、攻击路径、失败原因、影响和修复建议。

当存在多个已验证攻击面时，系统会暂停并让用户选择聚焦路径；选择会写入运行状态，AI 随后围绕该路径继续推进。

## 5. 子 Agent 与角色分工

| 角色                            | 主要职责                                                     |
| ------------------------------- | ------------------------------------------------------------ |
| Recon Cartographer              | 保证端口、服务和 HTTP 指纹覆盖，维护网络与服务地图。         |
| Vulnerability Analyst           | 根据指纹和证据形成漏洞假设，连接 CVE、TTP 和候选工具。       |
| Exploit / Proof Engineer        | 选择模块、编写或修复 PoC，准备 listener、payload、callback 和 readback。 |
| Result Analyst / Evidence Judge | 阅读工具原始输出，判断 Command Primitive、L4、L5 的证据是否达标。 |
| Flow Judge / Critic             | 识别跑偏、重复无进展或阶段跳跃，决定继续、纠偏、请求人工选择或报告。 |
| Operator Liaison                | 在攻击面、控制方向、L4 命令和 L5 目标等关键节点与操作者交互。 |

这些角色共享同一套证据、RunState、策略和审计边界，不允许子 Agent 绕过当前运行的授权或用历史经验替代本次验证。

## 6. 严格的证据体系

NetSec Agent 将工具执行记录与攻击成功证据分开管理。系统采用 L1-L5 五级评价框架，并在 L3 与 L4 之间单独设置 **Command Primitive**，用于区分盲命令执行和反馈型控制：

| 层级 | 系统认可的含义 |
| --- | --- |
| L1 Discovery | 已发现目标、端口或服务。 |
| L2 Hypothesis | 已形成有依据的漏洞假设。 |
| L3 Attack Surface | 已取得漏洞或攻击面的正向验证证据。 |
| Command Primitive | 已证明目标执行过命令，但没有反馈型控制通道。 |
| L4 Control | 已取得 session、远程命令输出、目标身份输出或目标侧 readback。 |
| L5 Impact | 已观察到服务、文件、进程或系统状态的 before/after 变化。 |

证据判定遵守几个明确原则：

- 不拿 Banner 或端口开放当 RCE。
- 不拿 `attempted`、payload 生成成功或“模块已运行”当利用成功。
- 不拿单独的 JNDI lookup、凭据有效或 Kali 本地打印内容当 L4 控制。
- 盲命令执行和反馈型控制独立判定：目标源地址 callback 对应 Command Primitive；session、远程命令输出或目标侧 readback 对应反馈型控制证据。
- L4 与 L5 不强制线性递进：已有 blind primitive 时，可以在授权模式下直接通过 before/after 证据验证 L5。

当证据不足时，系统返回 `pending` 或 `unknown`，并给出还缺少的最小验证动作；结论仅在证据达标后进入最终报告。

通用 proof-loop 可以简化为：

```text
listener ready
  -> trigger sent
  -> lookup / payload fetch
  -> callback / readback / session
  -> Command Primitive、L4 或 L5 证据判断
```

## 7. 用户掌握关键决策

AI 可以自主完成低风险分析和工具编排。高危动作在关键节点自动暂停，由用户决定是否继续：

- 从扫描和漏洞验证进入 RCE 或控制证明。
- 在多个 L3 攻击面之间选择聚焦路径。
- 已有命令执行能力后，选择继续获取反馈型控制还是验证影响。
- 决定目标侧 L4 命令或 L5 影响目标。
- 确认崩溃、重启、关停或 DoS 等高风险操作。

所有选择都会写入 checkpoint 和会话记录。任务可以从断点恢复，也可以回到分支点选择另一攻击面、另一条控制路径或另一种影响目标，而不覆盖之前的证据。

## 8. 工具与 PoC 能力

系统已经接入或预留以下能力面：

- **扫描与枚举**：Nmap、RustScan、Masscan、curl、WhatWeb、httpx、Web 内容发现和 SMB/Windows 枚举。
- **漏洞分析与验证**：Nuclei、Nikto、SearchSploit、Metasploit search/info/check 和安全验证工具。
- **利用与控制**：Metasploit RPC/session、WinRM、SMB、RDP、受控 Shell 和目标命令执行。
- **PoC 验证工坊**：临时 Python/helper、运行时 artifact、持久 Kali Bash、后台 listener、payload server、callback 和 before/after 观察。
- **动态扩展**：AI 可以查询工具库存、读取工具说明、加载 Skills 并提出新工具注册建议。

无论使用成熟框架还是 AI 临时生成的 PoC，调用参数、执行输出、目标绑定、风险判断和最终证据都会进入同一审计链路。

## 9. 安全边界与全程审计

系统允许 AI 使用广泛的工具与命令能力，同时通过授权范围、风险模式、证据要求和人工决策实施安全控制，按动作语义区分风险：

| 模式              | 允许范围                                                     |
| ----------------- | ------------------------------------------------------------ |
| `safe_recon`      | 主机发现、扫描、服务枚举和非侵入指纹。                       |
| `standard_verify` | 漏洞假设与 L3 攻击面验证，不执行 RCE 或影响动作。            |
| `rce_confirm`     | Command Primitive、session 和反馈型 L4 验证。                |
| `crash_confirm`   | 经人工确认的崩溃、重启、关停或 DoS 验证。                    |
| `full_lab`        | 授权范围内完整 L3、通道证明、L4/L5 测试，仍受 denylist 和审计约束。 |

Policy 层只裁剪授权和风险边界，不替模型决定漏洞是否成立。越界目标、持久化、传播、隐蔽、凭据外泄和破坏性操作等行为保持硬阻断或严格门控。

## 10. 运行结果

一次任务最终会留下三类可复盘结果：

- **证据材料**：原始 stdout/stderr、工具 artifact、callback、readback、session、before/after 和策略记录。
- **运行状态**：对话、攻击面、漏洞假设、当前路径、用户选择、checkpoint 和恢复信息。
- **测试报告**：目标与服务概览、漏洞结论、L1-L5 层级、PoC、影响、失败原因和修复建议。

报告中的关键结论都能追溯到本次运行的实际证据，模型总结用于组织和解释这些证据。

## 11. 当前能力与后续演进

当前系统已经形成从授权目标扫描、服务理解、漏洞假设、验证、PoC 调试、Command Primitive、L4/L5 判断到报告生成的核心闭环。

下一阶段计划接入独立的资产收集智能体，将当前“已知授权 IP 或网段”入口向前扩展到域名、子域名、解析关系、暴露资产和服务聚合。在统一授权与证据体系下，目标形态将演进为：

```text
授权域名
  -> 资产发现与归并
  -> 服务扫描与指纹
  -> 漏洞假设与验证
  -> PoC 与通道证明
  -> shell / 控制或影响证据
```

这项扩展完成后，系统将具备从“发现一个授权域名”到“取得可验证 shell 或控制证据”的全链路自动化能力。AI 负责认知、规划和执行，用户始终掌握高危决策权，系统持续守住授权、安全与证据边界。

## 12. 总结

NetSec Agent 让 AI 像真正的渗透工程师一样思考和行动：自主分析、形成假设、选择路径、修复失败并严格验证证据；用户决定高危方向，系统保证全程受控、可恢复、可分叉、可审计。