# NetSec Agent 系统设计白皮书

版本：v0.1  
定位：面向开发者、维护者和研究者的完整系统设计说明。  
当前状态：总体 Agent 设计已经形成闭环；v0.60 已把 prompt 形态推进到 append-only transcript cache design，新增持久 Kali operator shell，并把 Command Primitive、反馈型 L4、L5 impact 拆成独立证据层。最新补丁加入通用 proof-loop 证据状态机、JNDI/本地 helper 轻量库存、logged input sink 失败反馈、自由文本 operator objective，以及 v0.78 的 LLM evidence judge 通道：主 planner 或 Result Analyst 必须用 `evidence_judgements` 显式判定 Command Primitive / L4 / L5，harness 只做目标、证据引用和本地伪证据等最小校验后推进状态和 operator branch。系统不再依赖某几个静态 parser 模式硬判成功层级；parser 是事实抽取器，LLM 负责核心证据裁判。工程实现仍需通过 Kali 长 run 继续验证模型是否稳定沿通用 proof-loop 拿到 Command Primitive / L4 / L5。  
安全边界：仅用于用户自有、授权、隔离的本地 VM 实验室。

## 1. 设计结论

到当前阶段，NetSec Agent 的总体设计已经完成：它已经不是固定脚本或静态 pipeline，而是一个 LLM-first 的可恢复 Agent harness。代码侧的职责是提供工具服务、安全策略、上下文压缩、状态管理、证据落盘和用户交互；模型侧的职责是基于真实反馈动态选择工具、形成漏洞假设、调整参数、处理失败、请求 gate、推进阶段并生成报告。

可以概括为：

```text
架构完成，工程仍在收敛。
```

“完成”指设计面已经具备成熟 Agent 系统应有的主要部件：

- 主模型参与全流程，而不是只在某一步选择工具。
- 工具不是手写固定流程，而是 MCP 语义的 Kali 能力服务。
- DeepSeek function calling 是模型接口格式，MCP tools/list 和 tools/call 是主工具服务边界。
- 运行状态、证据、会话、上下文、checkpoint、报告全部落盘。
- 风险模式、scope、denylist、人工 gate 由 policy 层执行，不交给模型自觉。
- 漏洞假设由 LLM 基于证据生成，不使用硬编码漏洞规则库。
- skills 是成功经验记忆，不是绕过 LLM 决策的固定 replay。

“仍在收敛”指实现层仍可能存在：

- 工具 parser 对真实输出覆盖不足。
- 某些 CLI / TUI / Workbench 交互 bug。
- 模型偶尔重复请求被阻断工具。
- Metasploit RPC / session 行为需要更多真实模块验证。
- Skills 与动态工具注册需要更多成功 run 作为样本。

后续 bug 修复应以本文描述的目标行为为准。

## 2. 项目使命

本项目服务于一个受控本地研究任务：在普通 IP 网络靶机上验证 LLM-guided 自动化渗透测试流程，以便后续和 CoLoR 场景对比。

普通 IP 网络控制组的目标流程是：

1. 在 VMware 中建立 Kali 攻击机和 Windows Server 2022 靶机。
2. 部署真实 Windows-facing 服务和至少一个历史漏洞目标。
3. 开发 Kali 本地 Agent。
4. 让 LLM 使用 Kali 工具完成侦察、枚举、假设、验证、门控、证据和报告。
5. 使用 L1-L5 成功层级评估自动化测试效果。

该系统必须保持在用户自有、授权、隔离的实验室范围内。

## 3. 总体架构

当前主链路：

```mermaid
flowchart TD
    A["CLI / start wizard / Textual TUI / Workbench"] --> B["RunOrchestrator"]
    B --> C["SessionStore / EvidenceStore"]
    B --> D["MCP Tool Client"]
    D --> D1["in_process / stdio / remote_http"]
    D --> E["MCP tools/list"]
    E --> F["DeepSeek function schemas"]
    B --> G["DeepSeek LLMProvider"]
    G --> H["tool_calls or control JSON"]
    H --> D
    D --> I["MCP tools/call"]
    I --> J["ToolRegistry"]
    J --> K["PolicyEngine"]
    K --> L["ToolExecutor"]
    L --> M["Kali tool / internal tool / Metasploit RPC"]
    M --> N["Parser"]
    N --> O["Tool Output Analyst"]
    O --> P["Observer"]
    P --> Q["RunState update"]
    Q --> R["Context builder / Memory / Budget compaction"]
    R --> G
    Q --> T["Report writer"]
    C --> S["Resume / Replay / Audit"]
```

文字版：

```text
CLI / start / Workbench
  -> RunOrchestrator
  -> MCP Tool Client(in_process / stdio / remote_http)
  -> MCP tools/list
  -> DeepSeek function calls
  -> MCP tools/call
  -> ToolRegistry / Scope / Policy / ToolExecutor / Parser
  -> Tool Output Analyst
  -> Observer / RunState
  -> Critic
  -> SessionStore / EvidenceStore
  -> Report / Replay / Resume
```

## 4. 代码模块地图

### 4.1 入口层

- `agent/cli.py`
  - 主 CLI。
  - 提供 `run`、`start`、`runs`、`doctor`、`mcp`、`skills`、`profiles`、`tui`、`workbench`、`tools`。
  - 负责把用户参数转换成 orchestrator 参数。

- `agent/__main__.py`
  - 支持 `python -m agent`。

- `pyproject.toml`
  - 暴露 `netsec-agent = "agent.cli:main"`。

### 4.2 核心 Agent 层

- `agent/core/orchestrator.py`
  - 主 harness / loop。
  - 构建 intent 和 scope。
  - 做目标选择、LLM loop、工具调用、critic、checkpoint、报告。

- `agent/core/run_state.py`
  - 定义 `RunIntent`、`RunState`、`TargetCandidate`、`ServiceFinding`、`VulnerabilityHypothesis`、`ToolObservation`、`HumanGateRecord`、`RunSummary`。

- `agent/core/context.py`
  - 构建完整三层运行上下文，并生成发给模型的 append-only runtime delta。

- `agent/core/budget.py`
  - 上下文预算和三层五段式压缩。

- `agent/core/memory.py`
  - 观察选择、失败选择、phase memory、salience ranking。

- `agent/core/critic.py`
  - 工具反馈后的轻量评估与 control action 解析。

- `agent/core/observer.py`
  - 将 parser 输出应用到 `RunState`。

- `agent/core/tool_output_analyst.py`
  - 对高价值或 parser 不确定工具输出执行 LLM 辅助二次判读，返回 Observer 可消费的结构化 findings。

- `agent/core/policy.py`
  - scope、denylist、risk mode、gate、动态风险规则。

- `agent/core/executor.py`
  - 具体工具执行、内部工具执行、Metasploit RPC、命令构造和证据写入。

- `agent/core/parsers.py`
  - 工具输出解析。

- `agent/core/tool_registry.py`
  - YAML registry 加载、ToolSpec 转模型 schema。

- `agent/core/tool_discovery.py`
  - Kali 已知工具发现和动态注册模板。

- `agent/core/skills.py`
  - skill 搜索、加载、排序和摘要。

### 4.3 集成层

- `agent/integrations/mcp.py`
  - MCP tools/resources/prompts 描述。
  - `call_registered_tool` 统一执行入口。

- `agent/integrations/mcp_client.py`
  - 主 loop 使用的 MCP client 抽象。
  - `InProcessMCPToolClient` 是默认最快路径。
  - `StdioMCPToolClient` 通过子进程 JSON-RPC 调用同一 MCP server。
  - `RemoteHTTPMCPToolClient` 通过 HTTP JSON-RPC 连接独立 MCP tool service。

- `agent/mcp_server.py`
  - stdio / HTTP MCP server。
  - 对外暴露同一套 tools/resources/prompts，不重新实现 registry、policy、executor 或 parser。

- `agent/integrations/metasploit.py`
  - Metasploit RPC client、输出清洗、脚本提取和脱敏。

- `agent/integrations/kali_shell.py`
  - 持久 Kali operator shell。
  - 支持 `session_id`、cwd/env、stdin、timeout、后台 job、status/kill 和 job log。
  - 用于多步 PoC、监听器、依赖安装、payload wrapper、before/after 观察和 L4/L5 证据链。

- `agent/integrations/skills.py`
  - 从 run 导出 skill 包。

### 4.4 存储与报告

- `agent/storage/evidence.py`
  - run 目录、timeline、evidence 文件。

- `agent/storage/session.py`
  - transcript、checkpoint、snapshot、recap、context、Metasploit 状态、resume。

- `agent/reports/writer.py`
  - `run-state.json` 和 `report.md`。

- `agent/reports/bundle.py`
  - run bundle 导出。

### 4.5 UI 层

- `agent/ui/wizard.py`
  - `start` 引导入口。

- `agent/ui/textual_app.py`
  - Textual run browser。

- `agent/ui/workbench.py`
  - Textual Workbench。

- `agent/ui/rich_console.py`
  - Rich 输出辅助。

### 4.6 配置

- `configs/lab.example.yaml`
  - 实验室、run、scope、LLM、report 配置。

- `configs/tools.example.yaml`
  - 工具能力注册表。

## 5. Agent Loop 设计

### 5.1 核心原则

系统必须坚持：

```text
LLM 是主脑，代码是 harness。
```

代码不能把渗透流程固化成固定命令序列。代码只负责：

- 把可用工具暴露给模型。
- 把工具结果压缩成高信号上下文。
- 强制授权范围和风险策略。
- 记录证据、状态和会话。
- 在模型输出异常时修复、约束或请求重试。

模型负责：

- 根据当前阶段和证据选择工具。
- 形成漏洞假设。
- 根据失败反馈调整参数。
- 决定是否继续、切阶段、请求 gate、报告或停止。

### 5.2 Loop 步骤

每轮主循环大致是：

1. 构建 runtime context。
2. 通过 MCP `tools/list` 获取当前 phase 可见工具。
3. 转成 DeepSeek function schema。
4. 调用 DeepSeek provider。
5. 如果模型返回 tool call：
   - 解析 tool call。
   - 通过当前 MCP Tool Client 调 MCP `tools/call`。
   - MCP service 进入 registry / policy / executor / parser。
   - Observer 更新 RunState。
   - 将 tool feedback 返回模型。
   - Critic 根据反馈决定是否继续、报告、gate 或切阶段。
6. 如果模型不返回 tool call：
   - 尝试解析 control JSON。
   - 执行 `continue`、`phase_change`、`request_human_gate`、`report`、`stop` 等 control action。
7. 写 transcript、context snapshot、checkpoint。
8. 到达 step budget 或模型停止后写报告。

### 5.3 Control Actions

模型可以通过两种方式控制流程：

- 返回普通文本中的 JSON。
- 调用 control function tool。

当前 control actions：

- `continue`
- `phase_change`
- `request_human_gate`
- `report`
- `stop`

`request_human_gate` 只表达模型认为需要人工确认；真正能否确认、确认后能否执行，由 `PolicyEngine` 决定。

### 5.4 Planner / Executor / Observer / Critic 分工

这是单主模型、多角色语义的实现，而不是多个独立进程：

- Planner：DeepSeek 根据上下文选择下一步工具或 control action。
- Executor：`ToolExecutor` 执行工具。
- Tool Output Analyst：在高价值/不确定输出上读取受限长度的原始 stdout/stderr 和 parser 初判，产出结构化证据；它不执行工具、不替 Planner 规划攻击链。
- Observer：合并 parser 与 Tool Output Analyst 的 findings 并更新状态。
- Critic：工具反馈后的轻量二次判断，帮助处理失败、切阶段、请求 gate 或停止。

后续如果引入多 agent，可以把这些语义角色拆成不同模型调用或不同 provider，但当前实现先保持单 provider、可审计、低复杂度。

### 5.5 Attack-chain harness 主链路

v0.68 起，harness 的主职责是维护覆盖率、状态、证据、交互分支和成本控制，而不是用静态 parser 替模型判断漏洞。每个 open service 都进入独立 lifecycle：Observed service、Service fingerprinted、HTTP fingerprinted、L2 judged、Hypothesis queued 或 no clear hypothesis、L3 validation、Command Primitive、L4 feedback control、L5 impact。第一个 L3 候选不能遮蔽其它未完成 L2/L3 的服务。

工具输出先写唯一 raw artifact 和 artifact index；parser 只做低成本索引；Result Analyst 对目标相关输出做二次判读；主 agent 接收 ObservationPacket，包括 key facts、analyst findings、work order updates、coverage gaps、next exact tool calls 和 raw artifact paths。raw stdout/stderr 不进入主 prompt，需要时由模型按路径选读。

L3 focus、post-primitive control strategy、impact goal 都是运行时 checkpoint 分支。L4 与 L5 不强制递进：blind command primitive/OOB proof 可以进入直接 L5 impact 分支，反馈型 L4 仍作为 session 或远程输出目标。

## 6. MCP 工具服务设计

### 6.1 为什么需要 MCP 化

用户的目标是把 Kali 环境变成统一工具服务，而不是让主 loop 直接调用一堆 Python adapter。

当前已经形成：

```text
ToolRegistry / Executor / Policy / Parser
          ↑
      MCP Server / MCP Service
          ↑
   Agent Tool Client
          ↑
       LLM Loop
```

主 loop 不再直接调用 registry / executor，而是通过 MCP Tool Client 使用：

- `tools/list`
- `tools/call`
- `resources/read`
- `prompts/get`

这层的关键约束是：MCP transport 只改变“Agent 如何连接工具服务”，不改变工具服务本身。无论选择 `in_process`、`stdio` 还是 `remote_http`，最终都必须落到同一套 `ToolRegistry`、`PolicyEngine`、`ToolExecutor`、parser、Observer、EvidenceStore 和 SessionStore。这样新增 transport 不会造成三套工具行为，也不会让 Workbench、非交互 CLI 和 resume 出现不同安全语义。

### 6.2 MCP Client Transport

实现文件：`agent/integrations/mcp_client.py`

当前设计有三种连接方式。

| Client mode | 连接方式 | 适用场景 | 优点 | 注意事项 |
| --- | --- | --- | --- | --- |
| `in_process` | 主 Agent 在同一 Python 进程内调用 MCP service 函数 | 默认本机运行、开发、单机 Kali 实测 | 最快、最少进程开销、最容易调试 | 不是外部独立服务，但仍保持 MCP tools/list、tools/call 语义 |
| `stdio` | 主 Agent 启动 `agent.mcp_server` 子进程，用 stdin/stdout JSON-RPC 通信 | 验证真实 MCP server 边界、本机解耦、接近官方 stdio MCP 形态 | 能证明主 loop 不依赖内部捷径 | 有额外进程和 I/O 开销，server stderr/stdout 必须保持协议干净 |
| `remote_http` | Agent 通过 HTTP JSON-RPC 调用一个独立 MCP tool service | 后续把 Kali 工具面做成可外部复用服务，多客户端共享同一 Kali tool service | 服务可独立部署、可被外部客户端复用 | 需要先启动 HTTP MCP server，并明确 URL、认证和网络边界 |

默认使用 `in_process`。原因：

- Kali 本地运行，减少进程开销。
- 保持 MCP 语义边界。
- 对开发和单机实测最稳定。

`stdio` 和 `remote_http` 是为了让主 Agent 也能作为真正 MCP client 使用，而不是永远把 MCP 当成内部库。配置入口应统一落在 `RunConfig`：

```yaml
run:
  mcp_client_mode: in_process   # in_process | stdio | remote_http
  mcp_remote_url:
  mcp_stdio_command: []
```

非交互 `run`、`runs resume`、`start` 向导和 Workbench 最终都应把选择结果传入同一个 `RunOrchestrator -> build_mcp_tool_client()` 路径。当前文档层面的目标行为是：入口只负责收集配置，不能自己决定工具执行；工具执行仍由 MCP `tools/call`、PolicyEngine 和 Executor 统一处理。

### 6.3 MCP Tools

`registry_to_mcp_tools` 把 `ToolRegistry` 中的 ToolSpec 转成 MCP tool descriptor。随后 `mcp_tools_to_deepseek_tools` 转成 DeepSeek / OpenAI 风格 function schema。

所以模型看到的是 function calling 工具，但工具来源已经是 MCP descriptor。

### 6.4 MCP Resources

当前资源：

- `netsec://tool-inventory`
- `netsec://tool-registration-templates`
- `netsec://skills`
- `netsec://run-index`
- `netsec://current-session`
- `netsec://current-context`

资源用于给模型、用户或外部 MCP client 查询状态、工具库存、skills 和当前上下文。

### 6.5 MCP Prompts

当前 prompt：

- `netsec-tool-service-brief`

用于说明工具服务边界、调用路径、风险策略和能力模型。

### 6.6 Stdio / HTTP MCP Server

`agent/mcp_server.py` 提供 stdio 和 HTTP 两种 server transport。stdio 适合被本机 MCP client 作为子进程启动；HTTP 适合把 Kali 工具服务独立运行起来，让主 Agent 或其它客户端通过 URL 调用。

典型启动方式：

```bash
python -m agent mcp serve --transport stdio
python -m agent mcp serve --transport http --host 127.0.0.1 --port 8765
```

server 暴露的是同一套 MCP methods：

- `initialize`
- `tools/list`
- `tools/call`
- `resources/list`
- `resources/read`
- `prompts/list`
- `prompts/get`

`tools/call` 调用时需要携带 run 相关上下文，例如 `run_id`、`scope`、`mode`、`confirmed`、`require_human_gate_for`。这样远程/子进程 server 也能写入同一个 run 目录和 session 记录，而不是生成一套平行状态。

## 7. 工具 Registry 设计

### 7.1 ToolSpec

工具能力由 `configs/tools.example.yaml` 声明，加载为 `ToolSpec`。核心字段：

- `id`
- `binary`
- `category`
- `phases`
- `risk_level`
- `timeout_seconds`
- `input_schema`
- `output_parser`
- `min_mode`
- `direct_execution_from_mode`
- `visible_to_llm`
- `requires_human_gate`
- `requires_policy_decision`
- `requires_adapter`
- `requires_review`
- `policy`
- `notes`
- `retry_strategies`

### 7.2 能力级工具，而不是命令级脚本

工具 id 应表达能力，例如：

- `nmap_scan`
- `httpx_probe`
- `metasploit_module_run`
- `skill_search`
- `tool_inventory_query`

模型不应被迫选择“执行某个固定命令”，而是选择一个能力并给出参数和 reason。命令如何安全构造由 adapter / command_template 决定。

### 7.3 通用 command_template

部分工具通过手写 builder 构造命令；部分工具通过 `policy.command_template` 通用模板构造。通用模板适合：

- feroxbuster
- sqlmap safe probe
- wpscan fingerprint
- hydra configured credential check
- john / hashcat offline audit
- xfreerdp / evil-winrm connect check

模板必须配合 scope、risk、path allowlist、secret redaction 等策略使用。

## 8. 当前工具矩阵

工具矩阵不是一张“执行顺序表”，而是一张“能力边界表”。每个工具能力都回答四个问题：它适合哪个阶段、能给模型带来什么证据、最低需要什么风险模式、结果如何回到状态机。主 loop 每轮只把当前 phase 可见的工具交给模型，模型根据上下文选择；policy 再判断这次调用是否在 scope 和 mode 内；executor 执行后，parser / observer 把结果转成 RunState。这样既能让模型自由编排，又不会把 Kali shell 变成无约束执行环境。

### 8.1 工具矩阵总表

工具矩阵是能力面，不是固定执行顺序。某一次 run 中 nmap 和 Metasploit 出现最多，通常是因为当前服务面最短路径确实由“端口/版本识别 -> 已知模块/PoC -> 命令 primitive 或 session”构成；这不代表其它工具不可用。服务面换成 Web CMS、Java 管理台、SMB/WinRM/RDP、数据库、弱口令、文件泄露或源代码泄露后，内容发现、Web 扫描、协议枚举、凭据检查、离线审计、自定义脚本、skills 和动态模板会自然参与。Agent 的设计目标是让 LLM 按证据检索和加载工具，而不是把所有工具平均调用一遍。

| 能力域 | 工具 id | 主要阶段 | 风险语义 | 设计说明 |
| --- | --- | --- | --- | --- |
| 目标发现 | `nmap_host_discovery`, `nmap_ping_sweep`, `arp_scan_discovery`, `fping_sweep` | `target_confirmation`, `port_discovery` | low 到 medium | 用于确认目标在线或在授权 CIDR 内发现候选主机。发现多个候选时必须进入目标选择，而不是自动挑一个继续打。 |
| 端口发现 | `nmap_scan`, `rustscan_fast_ports`, `masscan_fast_ports` | `port_discovery` | medium 到 high | 让模型根据预算、噪声和模式选择全端口或分阶段扫描。`masscan` 由 policy 限速，避免在非 full lab 下产生过高影响。 |
| 服务枚举 | `nmap_service_scan`, `nmap_scan` | `service_enumeration` | medium | 将开放端口转成产品、版本、banner 和 CPE 类证据。nmap XML 是优先解析路径，文本解析是回退路径。 |
| HTTP 指纹 | `curl_http_probe`, `whatweb_fingerprint`, `httpx_probe` | `service_enumeration`, `web_enumeration` | low | 用于确认 Web 服务状态码、标题、header、技术栈和入口 URL。它们给 LLM 提供低成本高信号上下文。 |
| Web 内容发现 | `ffuf_content_discovery`, `gobuster_content_discovery`, `feroxbuster_content_discovery` | `web_enumeration` | medium | 用于在已确认 Web surface 上寻找路径、管理台或公开资源。wordlist、目标 URL 和速率应受 policy / template 控制。 |
| Web 扫描与验证 | `nikto_web_scan`, `nuclei_fingerprint`, `nuclei_safe_templates`, `sqlmap_safe_probe`, `wpscan_fingerprint` | `web_enumeration`, `vulnerability_hypothesis`, `validation` | low 到 high | 指纹类和验证类拆开。`nuclei_fingerprint` 允许 safe recon；`nuclei_safe_templates` 和 `sqlmap_safe_probe` 属于验证能力，通常需要 `standard_verify` 和 gate。 |
| Windows / SMB 枚举 | `smbclient_enum`, `enum4linux_ng`, `netexec_protocol_enum` | `service_enumeration`, `validation` | low 到 high | 用于 SMB share、匿名访问、域/主机信息、协议能力等枚举。`netexec` 风险更高，必须让 policy 决定 gate。 |
| Windows 连接检查 | `xfreerdp_connect_check`, `evil_winrm_connect_check` | `validation`, `rce_confirmation` | high 到 critical | 用于实验室授权凭据或会话验证。`evil-winrm` 被视为 session / RCE 类能力，不应在低模式中出现实际连接。 |
| 知识查询 | `searchsploit_lookup`, `metasploit_module_search`, `metasploit_module_info`, `metasploit_module_options` | `vulnerability_hypothesis`, `validation` | low | 帮助模型把服务版本和已知漏洞知识连接起来。它们不直接证明漏洞存在，只提供候选路径和模块信息。 |
| 验证与 exploit 框架 | `metasploit_check`, `metasploit_module_run`, `metasploit_console_rpc`, `metasploit_exploit` | `validation`, `rce_confirmation`, `impact_validation` | high 到 critical | `check` 与 `info` 分离，`run/exploit/session` 根据参数动态升风险。RPC 输出清洗后进入上下文，状态写入 SessionStore。 |
| Metasploit 状态 | `msfrpcd_status_check`, `metasploit_workspace_state`, `metasploit_session_list`, `metasploit_session_action` | `vulnerability_hypothesis`, `validation`, `rce_confirmation`, `report` | low 到 critical | workspace、job、session 不是旁路状态，必须进入 run session。session action 属于 critical，不能被普通验证模式绕过。 |
| Skills 记忆 | `skill_search`, `skill_load` | `service_enumeration`, `web_enumeration`, `vulnerability_hypothesis`, `validation` | low | 让模型显式检索和加载过往成功经验。Skill 只提供上下文建议，不能绕过当前 mode、scope 或 gate。 |
| 工具发现 / 注册 | `tool_inventory_query`, `tool_registration_propose`, `tool_registration_enable` | 全阶段或枚举/验证阶段 | low | 让模型知道 Kali 装了什么，并启用已审核模板。库存会轻量暴露 Java/Maven/JNDI helper 等 specialized helpers，例如常见路径下的 marshalsec/Rogue-JNDI/JNDIExploit jar；这些不是漏洞专用 adapter，仍需通过受控 Kali 执行面启动。未知工具只能 proposal，不能自动变成任意目标测试命令。 |
| 本地辅助 / Kali 执行面 | `local_shell_command`, `local_file_read`, `local_file_list`, `local_file_write_artifact` | 全阶段或 report | low 到 critical 动态判定 | `local_shell_command` 是 Kali 侧通用执行面，可用于环境检查、依赖安装、helper script、pipeline，以及从 Kali 发起的目标相关命令。它不是绕过 harness 的裸 shell，仍通过 MCP、Policy、EvidenceStore 和 SessionStore；命令语义如果构成 RCE/control 或 L5 impact，会按当前 mode/gate 动态升级风险。`local_file_write_artifact` 可写 helper artifact 或运行材料，但写文件本身不参与 L4/L5 成就判定。 |
| 持久 Kali Operator Shell | `kali_bash_exec`, `kali_bash_status`, `kali_bash_kill` | 全阶段，重点是 `validation`, `rce_confirmation`, `impact_validation` | medium 到 critical 动态判定 | 这是面向 LLM 自主测试的持久 Bash 能力。相比一次性的 `local_shell_command`，它保留 `session_id`、cwd/env、stdin、后台 job 和 job log，适合安装依赖、写脚本、启动监听器、等待回连、反复修改 PoC、做 before/after 观察。它仍是注册工具和 MCP function call，不会绕过 scope、mode、gate、timeout、脱敏、evidence 或 session 审计。 |
| 通用目标命令 | `target_shell_command` | `validation`, `rce_confirmation`, `impact_validation` | high 到 critical 动态判定 | 当显式 target metadata 有助于证据追踪时，模型可以用此能力在授权目标上组合 Kali 工具、Python helper、管道/链式 shell 命令来拿硬证据。它同样是 MCP function call，受 scope、mode、gate、timeout、脱敏、evidence/session 审计约束。RCE/control 类命令需要 `rce_confirm` 或 `full_lab`；关机、重启、删除、格式化、服务停止等 L5 影响类命令需要 `crash_confirm` 或 `full_lab`。 |
| 离线审计 | `john_offline_audit`, `hashcat_offline_audit` | `validation`, `report` | high | 只用于本地 artifact 的离线实验室审计，不负责从目标提取凭据。 |
| 凭据检查 | `hydra_configured_credential_check` | `validation` | critical | 只允许单个已配置实验室凭据检查，不暴露大规模爆破列表。 |
| 自定义验证 | `python_probe_runner` | `validation` | high | 用于受控的本地 probe 脚本。它不是任意 payload 入口，脚本引用和参数必须受 policy 约束。 |
| 隐藏人工基线 helper | `activemq_openwire_command_probe` | operator-only / 手动排障 | critical | 该工具已从模型可见工具面移除，只保留给操作员人工复现当前靶场基线和验证 parser。`tool_search` 不返回它，`tool_detail` 不暴露 schema，模型即使通过 `tool_call` 猜到 id 也会收到 `hidden_tool_call` 反馈。正式 Agent 主链路必须走通用 PoC/listener/proof 循环：模型自行根据证据写 helper artifact、启动监听/后台 job、触发路径、读取日志/目标 proof、做 before/after 影响验证。 |

### 8.2 工具如何参与模型决策

模型每轮看到的不是“全部工具无差别列表”，而是带有阶段和模式状态的能力列表。上下文会标注每个工具的 `mode_status`：

| `mode_status` | 含义 | 模型应该怎么做 |
| --- | --- | --- |
| `callable` | 当前模式可直接请求 | 可以作为下一步工具调用 |
| `requires_human_gate` | 当前模式允许，但执行前要人工确认 | 只有确有必要时才请求，并说明原因 |
| `blocked_by_mode` | 当前模式不允许 | 不应反复请求，应换路、报告边界或建议 resume 到更强模式 |

这解决了两个相互冲突的需求：一方面，模型要尽可能自由地选择工具和参数；另一方面，工具调用又必须始终处在授权和风险边界内。模型可以提出高风险路径，但执行层会决定是否允许、是否 gate、是否阻断。

### 8.3 为什么不是完全禁用 shell，也不是无限裸 shell

早期实现偏向“每个动作都必须有专用 adapter”，这会严重限制模型能力：真实渗透测试里经常需要临时组合 `netexec`、`curl`、`python3`、`nmap`、管道、一次性脚本或 Metasploit 之外的命令来验证路径。如果系统把这些能力提前藏起来，LLM 就会在正确思路上被工具面卡住，最终只能报告“无法继续”，这不符合本项目的 Agent 目标。

另一方面，完全裸 shell 也会破坏可审计、可恢复、可解析和风险控制。Agent 需要知道一次动作属于本地辅助、目标验证、L4 控制还是 L5 影响，需要能写入 transcript、evidence、checkpoint 和 report，也需要在模式不允许时触发 gate 或阻断。因此当前设计采用能力分层：

- 常见能力做成一等工具 adapter。
- 部分工具用 `command_template` 快速注册。
- 新工具先通过 inventory / proposal / enable 流程进入 registry。
- `local_shell_command` 承担 Kali 侧通用执行面：安装缺失依赖、运行辅助脚本、组合管道、调用没有专用 adapter 的命令形态，以及从 Kali 发起目标相关测试。它不要求显式 target 字段，但 Policy 会从命令文本识别授权目标、RCE/control 和 impact 语义，并把结果写入 evidence/session。
- `kali_bash_exec/status/kill` 承担持久 operator shell：当模型需要多步状态、当前目录、环境变量、stdin、后台监听器、长任务、反连等待或脚本迭代时，应优先使用它。该 shell 的设计目的不是放松审计，而是让 LLM 像 coding agent 一样能构造和修正临时工具，同时仍让每次命令、输出、job 和证据进入 Agent 状态系统。
- `target_shell_command` 承担“需要显式目标元数据的目标证据入口”。它允许 shell 风格命令和 Python helper，但要求声明目标、经过 MCP `tools/call`、PolicyEngine、EvidenceStore 和 SessionStore，并根据命令语义动态提升到 L4/RCE 或 L5/impact 模式。

这个设计的核心不是“禁止模型能力”，而是“不要让能力脱离 Agent 的状态、证据和门控系统”。模型可以选择强动作；系统负责确认当前模式是否允许、是否需要人工确认、如何脱敏、如何保存证据、如何在报告里区分 attempted、validated、controlled 和 impacted。

当前还没有把这些能力抽象成一个代码层统一 `ControlChannel` 类型。设计上，Metasploit session、WinRM/SMB/RDP one-shot 命令、`target_shell_command` 和 `kali_bash_exec` 都应被视为“可能形成控制通道或影响通道的执行面”；实现上仍由各自 parser 产出 `metasploit_session`、`access_check`、`target_command_result`、`kali_bash_result` 等 finding，再由 Observer 汇总判断 L4/L5。下一阶段如果要继续成熟化，可以把“能否 exec command、能否观察输出、能否造成 before/after impact”抽成显式 `ControlChannel`，让报告和 retry manager 用统一接口看待不同通道。

v0.50 又补了一层“主控路径与预算保护”。此前系统已经能到 L3，并且具备 Metasploit、WinRM/SMB/RDP、bash/script、target command 等控制能力，但真实 run 中模型可能把大量回合花在旁路枚举上，直到最后才尝试 exploit，导致 exploit 后没有预算检查 session、workspace、payload/listener 参数、credential candidate 或 impact。现在 `attack_path_manager` 会额外生成 `primary_control_path`：它从真实 parser finding 和 hypothesis 状态中选择最强 L3 attack-surface 路径，只总结证据和候选工具，不写死产品、端口或漏洞规则。`RunOrchestrator` 同时维护 L4/L5 budget reserve：当剩余 turn 进入保护区且 L4/L5 仍缺失时，低优先级 broad enumeration、无关内容发现和提前报告会被延期为结构化 feedback，模型下一轮应优先使用控制闭环工具。这个机制不替模型选择攻击链，只把“已验证攻击面出现后，预算应留给控制/影响闭环”变成运行时可见、可审计、可测试的 Agent 行为。

v0.59 在这个基础上加入“运行时 operator decision 分支”。用户在测试前通常不知道靶机会暴露哪些 CVE，因此系统不能要求 CLI 预先写死攻击面。正确流程是：Agent 先正常推进 L1/L2/L3；当 `attack_surface_queue` 中形成一个或多个已验证或值得继续打通的强 L3 候选时，如果启用了 `--interactive-attack-surface`，`RunOrchestrator` 先写入 `attack_surface_selection_branch` checkpoint，再暂停让操作者确认一个服务/CVE/path。选择结果写入 `attack_surface_focus_selected` checkpoint，并以 `operator_attack_surface_selected` event delta 追加给 LLM。之后模型仍自己决定查什么工具、写什么脚本、怎么验证 Command Primitive/L4/L5；系统只把明显偏离所选攻击面的控制/影响类工具调用转成 `attack_surface_focus_deferred` 反馈。

同一设计还覆盖三个后续分支，但它们不在 L3 后立刻触发。攻击面选择后，模型必须先在所选服务/CVE/path 上完成通道确认：通过 session、远程命令输出、目标可读 proof、目标源地址回连或最小可观测影响证明 Command Primitive / L4。只有已有 Command Primitive 或反馈型 L4 后，才可以启用 `--interactive-control-strategy`，让操作者选择 post-primitive direction：继续追求反馈型 L4、直接用已证明 primitive 推进 L5，或先做一次短 L4 尝试再转 L5；选择前写入 `control_strategy_selection_branch`，选择结果以 `operator_control_strategy_selected` 追加给 LLM。若操作者选择 `feedback_session_first` 且反馈型 L4 已建立，系统写入 `l4_command_selection_branch`，让操作者输入要通过该 session/control channel 执行的目标侧命令；选择结果以 `operator_l4_command_selected` 追加给 LLM，要求返回目标侧 stdout/stderr/session output。`impact_goal_selection_branch` 不应抢在这个方向选择之前出现：只有操作者选择 `command_primitive_then_impact` / `parallel_minimal_proof` 允许从 primitive 推进 L5 时，才启用 `--interactive-impact-goal`，让操作者选择关停服务、写 marker、重启、崩溃/DoS 或自由文本目标，例如“打开计算器”这类视觉 RCE proof。选择前写入 `impact_goal_selection_branch`，选择结果以 `operator_impact_goal_selected` 追加给 LLM。四类分支 checkpoint 都不被覆盖，所以同一 run 可以 resume 回任一分支点，选择另一条攻击面、另一种后续方向、另一条 L4 命令或另一种影响目标。

v0.62 进一步把“LLM 内部攻击面队列”和“操作者分支菜单”拆开。`attack_surface_queue` 可以继续包含 L2 candidate、observed service、hypothesis、attack path 和 parser finding，用于帮助模型发现和补验证；但 `attack_surface_selection_required` 只展示已经达到强 L3 的服务/CVE/path。普通开放服务、泛化 `web_surface/windows_access/proof_loop` 路径、`kali_bash_exec` 等工具路径、`attempted`、`validation_evidence_seen`、认证失败、本地工具缺失都不能让用户选择。这样用户看到的是“已经有缺陷/漏洞证据、值得聚焦打通”的攻击面，而不是端口清单。

v0.68 对 Log4Shell 的集成遵循同一原则，v0.71 进一步把“候选选择”和“通道确认”分开。Log4j 是 Java 应用中的 logging/input-sink 漏洞，不是一个可从端口号直接识别的网络服务；因此 `8080 open`、`http-proxy?` 或 HTTP timeout 只会驱动更深指纹和 L2 判读，不会直接进入菜单。只有 JBoss/WildFly/Tomcat/Jetty/Spring/Servlet/Log4j/JNDI、`log4shell lab ok`、scanner 命中或 JNDI/OOB canary 等证据产生高置信 hypothesis 后，系统才把 `tcp:8080 / CVE-2021-44228` 作为 validation-ready 攻击面供操作者选择。选择该候选不等于 Command Primitive/L4/L5；LLM 随后仍要按 input-sink -> listener -> payload fetch -> command proof 的链路做通道确认。`nmap --version-all`、raw GET/HEAD、curl/whatweb/httpx 都是等价 HTTP fingerprint 证据来源；它们服务于覆盖率和假设生成，而不是把当前靶机写成端口特例。

### 8.4 工具结果如何进入状态

每个工具执行后都会形成 `ToolOutput`，先通过 parser 得到第一层 `parsed_findings`；如果输出高价值或 parser 不确定，Tool Output Analyst 会补充第二层 LLM 判读 finding。Observer 根据合并后的 finding 类型更新状态：

| Finding 类型 | 更新内容 | 示例来源 |
| --- | --- | --- |
| `target_candidate` | `state.candidates` | nmap ping sweep、arp-scan、fping、masscan |
| `service` | `state.services` 和候选评分 | nmap XML/text、rustscan、masscan |
| `http_response`, `web_fingerprint`, `httpx_probe` | Web surface notes 和后续动作提示 | curl、whatweb、httpx |
| `content_discovery`, `web_scan_finding` | Web 路径和风险信号 | ffuf、gobuster、feroxbuster、nikto |
| `exploitdb_result`, `nuclei_result` | 假设验证证据 | searchsploit、nuclei |
| `metasploit_search_result`, `metasploit_module_info` | 模块和 CVE 候选证据 | Metasploit search/info/options |
| `metasploit_check_result` | L3 validation | Metasploit check |
| `metasploit_session` | L4 / L5 状态 | Metasploit exploit/session |
| `target_command_result` | L4 / L5 候选证据 | target_shell_command、netexec one-shot、kali_bash_exec 内部目标命令 |
| `kali_bash_result` | Kali operator shell session/job 状态 | kali_bash_exec/status/kill |
| `skill_search_result`, `skill_load_result` | recommended / loaded skills | skills 内部工具 |

WinRM/SMB/RDP 这类 one-shot 控制证据要特别区分“认证成功”和“命令执行成功”。`netexec_protocol_enum` 和 `evil_winrm_connect_check` 如果只看到 credential valid，可以贡献 L3/L4-adjacent 证据，但不应单独点亮 L4；只有出现 `Executed command:`、`whoami`、`hostname`、`ipconfig`、目标身份回显或等价目标命令输出时，parser 才会设置 `control_evidence=true`。这样可以避免把 banner、登录提示或凭据有效性误当成控制权。

这条路径保证模型不会直接拿一大段原始 stdout 猜状态，而是同时获得原始证据路径、短摘要、静态结构化状态和可审计的 LLM 二次判读状态。

## 9. Policy 和风险模式

### 9.1 PolicyEngine 职责

实现文件：`agent/core/policy.py`

负责：

- 校验目标是否在 allowed scope。
- 阻断 denied hosts。
- 根据风险模式判断工具是否可调用。
- 判断是否需要 human gate。
- 对部分工具做动态风险判断。
- 对 masscan 等高影响工具做参数约束。

### 9.2 风险模式语义

`safe_recon`：

- 只做低风险侦察。
- 高风险工具直接 blocked。
- confirmation 不能越过 mode floor。

`standard_verify`：

- 允许验证和较高噪声测试。
- 高风险验证需要 gate。
- critical / RCE / Crash 仍需专门模式。

`rce_confirm`：

- 普通测试默认可继续。
- RCE / critical 需要 gate。

`crash_confirm`：

- 普通测试默认可继续。
- Crash / DoS / critical 需要 gate。

`full_lab`：

- 授权 scope 内不额外 gate。
- 仍强制 scope、denylist、目标选择。

### 9.3 动态风险

某些工具的风险不只由工具 id 决定，还和参数有关：

- `nmap_scan` 的 `targeted_scripts`、`udp_light` 在 safe recon 下阻断，在 standard verify 起需要 gate。
- `metasploit_module_run` 若对 exploit module 执行 `run`，要求 `rce_confirm`。
- `metasploit_console_rpc` 若包含 exploit / session impact 命令，要求 `rce_confirm`。
- `masscan_fast_ports` 会限制 rate。

这些动态判断是安全策略，不是渗透流程硬编码。

## 10. 漏洞假设设计

### 10.1 正确语义

漏洞假设必须是 LLM-driven：

```text
工具结果 -> 结构化服务证据 -> LLM 生成 hypothesis -> LLM 选择验证策略
```

代码不应写死：

- 如果看到 ActiveMQ 5.18.2 就固定生成某 CVE。
- 如果看到某端口就固定执行某 exploit。
- 如果看到某 banner 就固定推进某路径。

代码可以提供：

- 服务、版本、banner。
- searchsploit / nuclei / Metasploit search 结果。
- 历史 skill 摘要。
- ATT&CK / CVE 映射字段。
- response contract，要求模型输出 hypotheses。

但判断应由模型基于上下文完成。

### 10.2 数据结构

`VulnerabilityHypothesis` 字段：

- `id`
- `target`
- `service`
- `title`
- `cve`
- `severity`
- `rationale`
- `evidence`
- `status`

状态可为：

- `hypothesis`
- `validation_evidence_seen`
- `validated`
- `confirmed`

### 10.3 Agent 如何促成假设

上下文中的 `response_contract.control_schema` 明确告诉模型可以返回 hypotheses。`phase_prompt` 和 `phase_memory` 提醒模型在 `vulnerability_hypothesis` 阶段基于证据提出假设，再进入 validation。

Observer 负责把模型控制 payload 中的 hypotheses 写入 RunState。

## 11. 上下文、记忆与压缩

### 11.1 三层上下文

实现文件：`agent/core/context.py`

每轮模型收到：

1. `stable_prefix`
2. `session_recap`
3. `working_window`

`stable_prefix`：

- 任务使命。
- 安全策略。
- 当前 scope。
- 当前工具列表。
- 工具库存。
- memory strategy。

`session_recap`：

- 运行摘要。
- 已知状态。
- 最近高信号观察。
- 失败摘要。
- 开放问题。

`working_window`：

- 当前 run 状态。
- 风险模式工具状态。
- 攻击链阶段。
- 服务、候选、假设、gates。
- recent observations / failures。
- available tools。
- auto skill memory / loaded skills。
- response contract。

### 11.2 记忆策略

实现文件：`agent/core/memory.py`

当前是可审计的 stdlib 手写启发式，不依赖外部向量库或商用记忆库。策略包括：

- 保留最新 observation。
- 根据 phase relevance 加分。
- 根据 failure category 加分。
- 根据 parsed findings 加分。
- 根据关键工具加分。
- 根据目标和假设相关性加分。
- 对 observation signature 去重。

这不是最终工业级长期记忆系统，但它符合当前项目要求：可移植、可审计、Kali 依赖少，并能在后续替换为更成熟的 memory backend。

### 11.3 三层五段式压缩

实现文件：`agent/core/budget.py`

策略名：

```text
three_layer_five_pass_runtime_compaction
```

五段包括：

1. `stable_prefix_guard`
   - 保留稳定控制面。
   - 保留 session recap 作为承接记忆。

2. `session_recap_guard`
   - 压缩 recap 中的近期观察、失败、notes、open questions。

3. `tool_result_distillation`
   - 截断长工具结果。
   - 限制 parsed findings 和 artifact paths。
   - 压缩 tool notes / retry strategies。

4. `salience_window_compaction`
   - 缩小 recent observations / failures。
   - 限制候选、服务、假设数量。

5. `emergency_tail_trim`
   - 最后手段。
   - 限制 available tools 和未注册工具列表。
   - 硬截断低价值长字符串。

### 11.4 Token 预算

`resolve_context_token_budget` 根据 provider / model 选择默认预算。

当前 DeepSeek v4 pro 默认按大上下文使用：

```text
131072
```

如果配置里显式设置 `run.context_token_budget`，则尊重配置。这个设计是为了避免把 DeepSeek v4 pro 锁进 demo 级小上下文，影响模型发挥。

### 11.5 Prompt Cache 与成本控制

一次完整 run 的成本不只取决于“总上下文窗口有多大”，还取决于每轮请求是否天然适合 prefix cache。DeepSeek 的 prefix cache 通常要求前置 token 完全一致；如果每轮把 run id、step、remaining budget、最新 observation、evidence 路径、checkpoint、动态工具状态都重渲染到靠前位置，即使语义类似，也会造成大量 `prompt_cache_miss_tokens`。成熟 coding agent 的关键做法不是每轮更聪明地重写 context，而是让请求形态接近“上一轮完整请求 + 最新交换追加在末尾”。因此 v0.48 后上下文系统按 append-only transcript 组织：

| 层 | 用途 | 是否进入 prompt 前缀 | 内容 |
| --- | --- | --- | --- |
| `SYSTEM_PROMPT + PLANNER_PROMPT` | Agent 固定任务契约 | 是，第一条 system message | 任务、边界、function calling、模式/gate 规则、输出协议 |
| `netsec_cacheable_prefix_v1` | 每 run 基本稳定的 cache 前缀 | 是，第二条 system message | mode、scope、目标来源、tool index、control schema、工具 `usage_digest` |
| function tools schema | 模型可调用工具协议 | 是，作为稳定 bootstrap tools 数组 | 默认 5 个 MCP bootstrap 函数：`tool_search`、`tool_detail`、`resource_read`、`prompt_get`、`tool_call` |
| `agent_turn_delta_v1` / `append_only_runtime_delta_v1` | 每轮动态决策上下文 | 否，追加在消息尾部 | phase guidance、state pointer、latest observation/failure/service/hypothesis、attack path 摘要、少量 tool policy sample |
| compact tool feedback / event delta | 工具结果和状态变化 | 否，追加在消息尾部 | 工具成功/失败摘要、关键 parsed findings、artifact 路径、phase redirect/gate/checkpoint 等事件 |
| full runtime context snapshot | replay/resume/调试 | 不直接作为 prompt 全量发送 | 完整 `stable_prefix/session_recap/working_window`，写入 SessionStore |
| raw evidence | 审计和必要时读取 | 不默认发送 | 原始 stdout/stderr、长输出、banner、stack trace，放 artifact |

具体实现原则：

- `build_runtime_context` 继续生成完整三层上下文并落盘，保证 resume、replay、debug 不丢信息。
- `prompt_delta_from_runtime` 负责生成发给 LLM 的 append-only 动态后缀：删除完整 `stable_prefix`，把详细 `available_tools` 压成轻量 `tool_policy_sample/tool_index`，只保留 state pointer、最新 observation/failure/service/hypothesis、少量 risk/mode/tool 状态和 artifact 引用。
- 默认 `run.tool_schema_mode=mcp_dynamic`：function schema 只暴露 5 个稳定 MCP bootstrap 函数。完整 Kali 工具不再每轮作为完整 function schema 发送，而是以稳定工具索引、`usage_digest`、MCP resource 和 `tool_detail` 的方式按需加载。
- `tool_search` 负责按能力、阶段、类别、风险检索注册工具；`tool_detail` 返回某个工具的完整 input schema、notes、policy、parser、retry guidance；`resource_read` 读取工具库存、当前上下文、当前 session、skills 等 MCP resource；`prompt_get` 加载 tool service brief、run brief、trace brief、skill brief；`tool_call` 通过 `tool_id + arguments` 调用真实注册工具。
- `tool_call` 不是旁路执行器。`RunOrchestrator` 会把它展开为真实注册工具调用，因此 retry manager、PolicyEngine、human gate、ToolExecutor、parser、Observer、EvidenceStore、SessionStore 和报告仍看到真实工具，例如 `nmap_scan`、`metasploit_module_run`、`local_shell_command` 或 `target_shell_command`。
- 兼容模式 `all_visible_tools_stable` 仍可用于对比或调试：它把全部模型可见工具作为稳定 tools 数组提供给 DeepSeek，但默认不再使用。阶段和模式不通过“隐藏工具”表达，而是通过动态 context、`mode_status`、PolicyEngine、human gate 和工具反馈表达。
- 最近 observation 只给摘要、少量 parsed findings 和 evidence 路径；原始输出不默认进入 prompt。长 Metasploit banner、stack trace、重复失败输出应在 adapter/parser 层清洗或摘要化。
- 主 loop 每轮 messages 结构固定为：前两条 system 保持稳定，后续消息只追加 `agent_turn_delta_v1`、assistant tool call、tool feedback 和 event delta。除非达到 compaction 阈值，否则不再用一大块新 current state 替换旧消息；compaction 发生时相当于开启一个新的缓存段。
- Critic 使用同一份瘦身 delta 语义，避免每个工具反馈后再把完整三层上下文发送一遍。
- 每轮写入 `prompt_profile_v2_append_only`，按组件估算 `stable_prefix_total`、`tool_schema`、`latest_delta_message`、`latest_runtime_delta`、`append_only_history` 的 chars / estimated tokens，并记录 hash 与 `tool_schema_strategy`。默认策略值应为 `mcp_dynamic`；真实计费仍以 DeepSeek 返回的 `usage.prompt_cache_hit_tokens`、`usage.prompt_cache_miss_tokens` 为准；prompt profile 用来解释是哪一块在烧 token。

调研依据：

| 来源 | 可迁移结论 | 本系统采用方式 |
| --- | --- | --- |
| DeepSeek Token Usage / Context Caching 文档 | DeepSeek 区分 `prompt_cache_hit_tokens` 与 `prompt_cache_miss_tokens`，cache 命中依赖后续请求与已缓存 prefix 的匹配。 | 固定 system/cache prefix/bootstrap tools，让动态 run state 以 append-only delta 追加；用 `prompt_profile_v2_append_only` 对照 DeepSeek usage。 |
| OpenAI Prompt Caching 文档 | prompt caching 会自动作用于较长 prompt 的重复前缀，响应 usage 中会出现 cached tokens；更稳定、更长的共享前缀更容易降本。 | 固定 system prompt、稳定 prefix 和稳定 bootstrap tools 数组，并记录 hash。 |
| Anthropic Prompt Caching 文档 | tools、system、messages 等 prompt 片段可被缓存；工具定义和系统指令适合放在 cacheable prefix。 | 默认只缓存少量 bootstrap tool schema；工具长说明进入 `usage_digest` 稳定前缀，动态观察只放后缀。 |
| Gemini Context Caching 文档 | 长系统指令、工具、参考材料适合放进可复用 cached content；动态请求只追加小上下文。 | 原始 evidence 和长输出不默认入 prompt，只保留摘要和 artifact 引用。 |
| MCP Tools 规范 | 工具通过 `tools/list` 暴露 schema，通过 `tools/call` 执行，工具面可以作为统一服务层管理。 | 主 loop 通过 MCP Tool Client 暴露 bootstrap tools，并通过 `tool_call` 回到同一套 registered tool execution。 |
| `Don't Break the Cache` 2026 Agent 评测 | 多轮工具调用 Agent 中，缓存稳定系统提示、把动态工具结果排除在缓存边界外，比天真缓存全上下文更可控；论文报告多厂商下成本下降约 45%-80%。 | 本系统把原始 evidence、长 stdout/stderr、重复失败和 checkpoint 放在外部存储或动态后缀，不放进稳定前缀。 |

参考链接：DeepSeek `https://api-docs.deepseek.com/news/news0802`、OpenAI `https://platform.openai.com/docs/guides/prompt-caching`、Anthropic `https://docs.anthropic.com/en/docs/build-with-claude/prompt-caching`、Gemini `https://ai.google.dev/gemini-api/docs/caching`、MCP Tools `https://modelcontextprotocol.io/specification/2025-06-18/server/tools`、Agent cache 评测 `https://arxiv.org/abs/2601.06007`。

v0.46 已把动态工具协议落地为默认 `mcp_dynamic`，v0.48 则把 prompt 请求形态继续改成 append-only transcript。v0.56/v0.57/v0.58 进一步处理“缓存命中高但总 token 仍爆”的问题：tool feedback 发给 LLM 时只保留短 summary、`command_preview`、瘦身 `request_arguments`、prompt-safe parsed finding 摘要和 artifact 路径；长命令、脚本、stdin、raw stdout/stderr、完整 resource text 和大 schema 保留在 artifact/session 中，需要时再由模型读取更窄的文件或资源。`resource_read(netsec://current-context)`、`tool_detail`、`tool_call_result`、`metasploit_module_info` 等高风险大对象进入 prompt 前会经过统一 `prompt_slimming`：保留 URI、字符数、关键状态、schema keys、少量 options/payload sample、proof/impact 关键字段和读取规则，不再把完整 current-context 或完整 tool schema 追加到 append-only history。普通注册工具的结构化输出仍以完整 parser findings 供状态机使用，避免降低 nmap/service/L1-L5 判定能力；只有 observation/recap/tool feedback 这类模型可见后缀被瘦身。MCP `tool_call` 外层也只保存 nested result 摘要，避免 stdio/remote 场景把完整 nested output 再包一层进入 append-only 后缀。默认 `transcript_compaction_message_threshold=56`、`transcript_compaction_recent_messages=24` 会更早切分新的缓存段；同时 append-only suffix 估算超过约 80k token 时触发 `append_only_suffix_token_threshold` compaction。后续继续优化的重点不是减少模型可用能力，而是增强搜索排序、工具详情摘要、模板注册质量、parser 插件化、LLM-assisted structured extraction，以及在真实 DeepSeek usage 中验证缓存命中和总 token 是否同步改善。

当前状态必须谨慎表述：append-only 和 MCP dynamic 已经让缓存命中率具备达到 90% 左右的结构基础，但高命中率不等于低总成本。长 run 如果每轮都追加大段工具反馈、重复失败摘要、脚本参数、完整 `resource_read(current-context)` 或 nested result，旧前缀可能命中缓存，新的 append-only 后缀仍会把 total tokens 推到千万级。后续排查应同时看 DeepSeek `prompt_cache_hit_tokens/prompt_cache_miss_tokens` 和 Agent `prompt_profile_v2_append_only.cache_diagnostics.cost_risk_flags`：`append_only_history_large` 说明后缀历史太大，`latest_delta_large` 说明最新 delta 太大，`tool_schema_large` 说明工具 schema 仍过重，`compaction_threshold_exceeded` 或 `append_only_history_exceeds_compaction_token_threshold` 说明应检查 compaction 是否触发。不要用简单缩小 `context_token_budget` 作为第一反应；优先确认 `resource_read/tool_detail/tool_feedback` 是否已经被 prompt-safe slimming，减少无效回合，把原文 evidence 放 artifact，通过 attack_path_manager 防重复。

v0.50 的主控路径和预算保护属于“能力效率”优化，而不是 prompt cache 本身。它减少的是无效或低优先级回合：当 L3 attack-surface 已形成时，系统不再让模型在最后几个 turn 继续泛化枚举或写报告，而是把剩余预算导向 exploit、session list、workspace state、payload/listener retry、credential candidate、远程命令输出、目标可读 proof file、Command Primitive 和 L5 before/after。这样做不会提高 provider 的 prefix cache 命中机制，但能降低达到 L4/L5 所需的总 turn 数，从而间接降低总 token 成本。cache hit ratio 仍要看 DeepSeek usage；任务效率则要看 L3 attack-surface 到第一次 control-capable 或 command-primitive tool call 的 turn gap 是否缩短。L4 证据阶梯固定为“真实 session/远程命令输出优先，目标可读 proof file 其次”；OOB callback 仅作为 blind Command Primitive，不再算反馈型 L4。L5 可以复用 L4 控制通道，也可以复用已证明的 blind command primitive，只要给出停止服务、重启/崩溃、文件/进程/网络状态变化等 before/after 证据。

一次完整请求从缓存视角看应当是：

```text
system fixed prompt
  + netsec_cacheable_prefix_v1
  + stable bootstrap function schema
  + previous conversation messages
  + latest agent_turn_delta_v1
  + assistant tool call/control
  + compact tool feedback or event delta
```

其中前三段应该尽量稳定，后面的对话部分应尽量保持 append-only：下一轮请求以前一轮请求作为前缀，只在末尾增加最新交换。`tool_search/tool_detail` 的存在不是为了降低模型能力，而是把“可用能力发现”和“完整工具参数详情”改成按需加载：模型仍能调用所有注册工具，只是不用每轮把所有工具完整 schema 都塞进 prompt。

成功标准：

- 同一 run 内，前两条 system messages 的 hash 应保持稳定。
- 同一 run 内，`prompt_profile_v2_append_only.tool_schema_strategy` 默认应为 `mcp_dynamic`，`hashes.tool_schema` 应保持稳定；如果变化，应检查是否切换了 `tool_schema_mode`、修改了 bootstrap tools，或 provider 侧重组了 tools schema。
- `prompt_profile_v2_append_only.cache_diagnostics.expected_stable_prefix_tokens` 应能解释稳定前缀大小；`expected_append_only_suffix_tokens` 会随 run 增长，但应主要以已缓存前缀形式被 provider 命中。
- DeepSeek 报告中的 cache hit ratio 应逐轮提升；长 run 目标是 90% 以上 cache hit。
- 如果 miss 仍高，应先看 `prompt_profile_v2_append_only.hashes.stable_prefix_total` / `hashes.tool_schema` 是否每轮变化，再看 `latest_runtime_delta` 是否过大，最后看 provider 是否把 tools schema 或消息重组方式纳入缓存前缀。

### 11.6 设计边界

当前上下文系统借鉴了成熟 coding agent 的思路：

- 稳定前缀。
- 近期工作窗口。
- 摘要承接。
- 工具结果蒸馏。
- 失败反馈保留。
- 可恢复 checkpoint。

但它不是 Claude Code 或 Codex 的内部实现复刻，也不是成熟向量记忆系统。后续成熟化可以接入：

- provider tokenizer。
- embedding / vector store。
- semantic episodic memory。
- per-tool output summarizer。
- prompt cache 友好的稳定前缀拆分。

## 12. SessionStore 与 EvidenceStore

### 12.1 分层原则

证据存储和任务恢复必须分开：

- EvidenceStore：记录证据、timeline、raw output。
- SessionStore：记录会话、transcript、checkpoint、snapshot、resume 状态。

这样可以避免把取证材料和 Agent 恢复状态混成一个不可维护的目录。

### 12.2 EvidenceStore

实现文件：`agent/storage/evidence.py`

负责：

- 创建 run 目录。
- 创建 `evidence/`。
- 写 `timeline.jsonl`。
- 写 tool stdout / stderr artifact。
- 写 policy decision 和 tool output event。

### 12.3 SessionStore

实现文件：`agent/storage/session.py`

负责：

- `session/session.json`
- `session/transcript.jsonl`
- `session/recap.json`
- `session/context.json`
- `session/metasploit.json`
- `session/checkpoints/*.json`
- `session/checkpoints/latest.json`
- `session/snapshots/*.json`
- snapshot hash manifest

记录内容包括：

- LLM messages。
- tool calls。
- decision context pack。
- phase、step、budget。
- gates。
- recent observations。
- tool registry snapshot。
- config / scope / intent snapshot。
- Metasploit workspace / module / session 状态。
- last checkpoint。
- pending actions。

### 12.4 Resume

`runs resume` 从 checkpoint 恢复：

1. 读取 checkpoint。
2. 校验 snapshot hash。
3. 恢复 RunState。
4. 恢复 registry snapshot。
5. 重建 scope。
6. 继续 LLM-first loop。

这使系统具备类似 Codex / Claude Code CLI 的可恢复任务管理基础。

## 13. Parser 和 Observer

### 13.1 Parser 策略

实现文件：`agent/core/parsers.py`

当前 parser 是手写确定性解析器，原因：

- Kali 依赖少。
- 可审计。
- 测试 fixture 容易维护。
- 不把解析正确性交给模型猜。

优先级：

- nmap 优先 XML 结构化解析。
- JSONL 工具优先结构化解析。
- 文本工具用正则和行级解析。
- 无法可靠解析时回退 generic summary。

局限：

- 真实工具输出变体很多，需要持续补 fixture。
- 对复杂工具的语义理解不如专用库或官方 JSON。

后续成熟化方向：

- 尽量让工具输出 JSON / XML。
- 对每个工具补真实 Kali fixture。
- 引入 schema validation。
- 对 parser failure 建立回归测试。

### 13.2 Tool Output Analyst

实现文件：`agent/core/tool_output_analyst.py`

静态 parser 不再承担所有语义判断。当前实现增加第二层 LLM 辅助判读：

- 触发条件：实际执行模式下，高价值工具或 parser 初判不确定的输出，例如 Metasploit、nuclei、PoC runner、持久 Kali shell、目标命令输出。
- 输入：受长度限制的 stdout/stderr、request arguments、artifact paths 和已有 parsed findings，不携带完整工具 schema，也不追加到主 planner transcript。
- 输出：`validation_result`、`proof_loop_observation`、`target_command_result`、`tool_exec_failure_feedback`、`metasploit_session` 或 `llm_tool_output_analysis`。
- L2 输出：当 HTTP/body/banner/service 指纹只支持“疑似漏洞”而不是验证成功时，输出 `vulnerability_hypothesis`，由 Observer 写入 `state.hypotheses`，但不点亮 L3。
- 约束：只能引用工具输出中的证据；不确定时返回 unknown 和推荐下一步，不得臆造漏洞、session、command primitive 或 impact。
- 成本控制：默认 `run.tool_output_analysis_mode=uncertain_or_high_value`，`run.tool_output_analysis_max_chars=6000`；完整原文仍保存在 evidence/session。

这层用于解决“真实输出已经包含关键事实，但静态 parser 因格式变体漏识别”的问题，例如 scanner 明确写出 `Log4Shell found via ... (header: User-Agent)` 时，应进入 L3 攻击面而不是停留在 `status=unknown`。

如果分析员或主模型产生带 CVE 的高置信 hypothesis，`AttackWorkOrder` 会创建 `hypothesis_validation` 工作单，提供匹配该 CVE 或 service:port 的 scanner、Metasploit check/module run、nuclei、安全 PoC/canary 或等价验证建议。v0.71 后，这类工作单不再阻止 operator branch 出现；它是选中候选后的验证/通道确认任务，而不是让低价值服务拖住高置信候选的硬门。这样系统能先把多个高风险候选列给操作者选择，再让 LLM 在所选分支上完成验证和 proof-loop。

### 13.3 Observer

Observer 根据 parsed findings 更新：

- `state.candidates`
- `state.services`
- `state.hypotheses`
- `state.observations`
- `state.gates`
- `state.summary`
- `state.next_actions`
- `state.phase_memory`

Observer 不负责“判断哪个漏洞一定存在”。它只把结构化证据写入状态。

## 14. Skills 设计

### 14.1 Skill 是什么

Skill 是从成功 run 导出的经验包，包含：

- `skill.json`
- `SKILL.md`
- `run-summary.json`
- 可选 `recap.json`
- 可选 source run 路径

它用于给模型提供历史经验，不是固定 replay。

### 14.2 Skill 生命周期

导出：

```text
run -> replay summary -> skill manifest -> SKILL.md
```

搜索：

```text
current state + query -> skill ranking
```

加载：

```text
skill_load -> compact guidance -> loaded_skills
```

自动推荐：

```text
RunState + artifacts/skills -> auto_skill_memory / recommended_skills
```

### 14.3 安全要求

Skill 不能让模型：

- 复用旧目标 IP。
- 无条件重放高风险动作。
- 跳过当前 scope / gate / mode。

Skill 只能提供经验和策略提示，所有工具调用仍必须经过 MCP / Policy。

## 15. 动态工具发现与注册

### 15.1 目标

用户希望 Kali 中新装工具后，模型能知道并提出使用，而不是每次都手动改代码。

当前设计：

- `discover_known_tools` 扫描已知 Kali 工具。
- `tool_inventory_query` 让模型查询库存。
- `tool_registration_propose` 让模型提出注册需求。
- `tool_registration_enable` 启用已审核模板。

### 15.2 安全边界

不能让模型把任意二进制变成目标攻击工具。原因：

- 任意 shell 容易绕过 scope。
- 难以做风险分类。
- 难以解析结果。
- 难以做审计和复现。

因此：

- 已知模板可启用。
- 未知工具只能 proposal。
- 开发者审核后补 adapter / parser / policy。

## 16. Metasploit 设计

### 16.1 双路径

当前支持：

- `msfconsole -q -x ...`
- Metasploit RPC

RPC 通过环境变量启用：

- `NETSEC_MSF_ADAPTER=rpc`
- `MSF_RPC_HOST`
- `MSF_RPC_PORT`
- `MSF_RPC_USER`
- `MSF_RPC_PASS`
- `MSF_WORKSPACE`

### 16.2 RPC 状态

RPC 执行后写入：

```text
session/metasploit.json
```

内容包括：

- workspace。
- module。
- target。
- rport。
- 脱敏配置。
- 脱敏脚本。
- parsed findings。
- check result。
- session result。

设计要求：Metasploit 状态必须进入 SessionStore，不允许单独长出一套平行状态系统。

### 16.3 输出清洗

Metasploit banner、ASCII art、数据库提示等会在 adapter 层清洗，减少上下文污染。raw output 仍写入 evidence。

### 16.4 风险策略

- `search` / `info` / `options`：低风险。
- `check`：高风险验证。
- `module_run`：根据 run_action 和 module 类型动态判定。
- `exploit` / session action：critical。

### 16.5 Session 失败与命令 Primitive

Metasploit session 成功是强 L4 证据，但不是唯一有效路径。人工基线已经证明，某些目标会成功加载 exploit 提供的配置并执行 blind command，却因为 payload、反连、Defender/EDR、handler、目标进程权限或模块 target 细节无法建立 meterpreter/shell session。在这种情况下，`Exploit completed, but no session was created` 只能说明 session 没开，不等于漏洞不可用。系统应将 generic command payload 记录为 proof-pending；如果随后观察到目标源地址 callback，则点亮 Command Primitive；如果随后通过同一 primitive 让服务停止、崩溃、重启或产生其它 before/after 状态变化，则可以点亮 L5，即使 L4 session 仍为 false。

这也是为什么 v0.54 把 evidence layer 从线性阶梯改成三层并列判断：Command Primitive 证明“能让目标执行命令”，L4 证明“能拿到反馈型控制”，L5 证明“能造成可观测影响”。Agent 在 `full_lab` 中的目标不是执着拿 session，而是尽可能取得真实测试效果：能拿 L4 就拿 L4；拿不到 L4 但已有 blind primitive，就推进 L5 before/after。

## 17. CLI / TUI / Workbench 设计

CLI/TUI/Workbench 的设计目标不是做三套互不相干的入口，而是给同一个 Agent 后端提供三种使用姿态。开发和回归测试需要可复制的命令行，普通用户需要一步步选择模型和目标，长任务需要能查看、恢复和处理 gate 的工作台。因此 UI 层必须薄，状态和安全逻辑必须都留在 `RunOrchestrator`、`PolicyEngine`、`SessionStore` 和 MCP 工具服务里。

### 17.1 CLI 三层

第一层是非交互命令，例如 `python -m agent run ...`。它的价值是确定性强：同一个命令、同一个配置、同一个 target，理论上能复现同样的 Agent harness 行为。后续 Kali bug 反馈、CI 回归、日志采集都应该优先使用这一层。

第二层是 wizard，即 `python -m agent start`。它把用户原本要写在命令里的 provider、model、mode、target、execute、gate、Metasploit RPC 等参数变成一组交互问题。它不改变后端语义，只是把人工启动体验变得更像常见 Agent CLI。

第三层是 Textual TUI / Workbench。TUI 偏历史 run 浏览，Workbench 偏任务创建和运行管理。它们需要读写 SessionStore，而不是自己维护一份 UI 状态；否则 resume、checkpoint、gate、skill 会和命令行出现两套不同语义。

### 17.2 当前入口职责表

| 入口 | 用户意图 | 后端路径 | 设计重点 |
| --- | --- | --- | --- |
| `run` | 启动一次完整 LLM-first run | CLI args -> RunOrchestrator -> MCP client | 非交互、可复现、适合实测和回归 |
| `start` | 通过向导启动或恢复任务 | Wizard options -> cmd_run / runs resume | 降低使用门槛，确保 mode/target/gate 被正确传递 |
| `runs` | 查看、恢复、导出历史任务 | SessionStore + EvidenceStore + Report | 让中断后的任务像 Codex/Claude Code 会话一样可恢复 |
| `doctor` | 检查配置和工具可用性 | Config + ToolRegistry + shutil.which | 不扫描目标，只判断本地环境是否满足运行条件 |
| `tools inventory` | 查看 Kali 工具库存和注册覆盖 | tool_discovery + registry | 找出已安装但未接入或未审核的工具能力 |
| `list-tools` | 查看模型可见工具 schema | ToolRegistry -> DeepSeek schema | 调试模型能看到哪些 function tools |
| `mcp` | 查看 MCP tools/resources/prompts 或启动 server | integrations/mcp.py | 验证工具服务边界，支持后续外部 MCP client |
| `skills` | 导出、搜索、加载经验包 | integrations/skills.py + core/skills.py | 把成功 run 变成可复用上下文记忆 |
| `profiles` | 查看风险模式和有效 profile | Config + Policy descriptions | 给用户解释当前模式行为 |
| `tui` | 浏览历史 run | Textual app + SessionStore | 用终端 UI 看状态、上下文、replay、报告 |
| `workbench` | 创建、恢复、观察、gate、skill | Textual app + RunOrchestrator | 向完整 Agent 应用形态演进 |
| `dry-run-tool` / `run-tool` | 单工具调试 | PolicyEngine + ToolExecutor | 调试 adapter、policy、parser |
| `ask-once` | 单轮模型工具选择调试 | LLMProvider + registry schema | 保留为诊断入口，不代表正式 Agent loop |

### 17.3 Workbench 目标形态

Workbench 最终应像一个终端版 Agent 控制台。用户进入后，不应该还需要记住长命令；他应该能在同一界面选择模型、选择风险模式、选择目标来源、确认 scope、启动任务、看到模型每轮决策、看到工具调用和解析结果，并在 gate 出现时做明确确认。确认后，同一个 run 必须继续，不应跳过或丢状态。

Workbench 的几个核心面板应有明确职责：

| 面板 | 职责 | 数据来源 |
| --- | --- | --- |
| Launch / Resume | 新建任务或选择 checkpoint 恢复 | config、SessionStore run index |
| Mode / Target | 选择 provider、mode、target mode、scope | lab config、用户输入 |
| Live Log | 实时显示 run_started、tool_call、policy、feedback、gate | orchestrator event_sink |
| Dashboard | 显示 phase、L1-L5、target、turn budget、checkpoint | run-state.json、session index |
| Trace / Replay | 压缩展示模型 turn、工具调用和反馈 | transcript.jsonl |
| Context | 查看最近一次 decision context 和压缩报告 | session/context.json |
| Skills | 搜索、加载、导出 skill | artifacts/skills、run replay |
| Metasploit | 查看 workspace、module、check、session 状态 | session/metasploit.json |
| Gate Form | 展示工具、风险、目标、理由并等待人工确认 | PolicyEngine / orchestrator callback |

这个设计有一个重要约束：Workbench 不能自己决定工具是否允许执行。它只能把用户确认传回 orchestrator，最终仍由 `PolicyEngine` 和 MCP `tools/call` 决定是否 allow、gate 或 block。

### 17.4 模式边界的 UX 要求

Agent 不能让用户把“模式边界”误解成“执行失败”。例如 `standard_verify` 达到 L3 后，如果下一步需要 L4 control，系统应明确提示：当前 run 已完成验证模式目标；继续控制目标需要 resume 到 `rce_confirm` 或 `full_lab`。这个提示应同时出现在：

- `report.md` 的 Outcome Assessment。
- `report.md` 的 Resume Guidance。
- `RunState.next_actions`。
- `runs status` / Workbench dashboard 的后续动作区。
- 模型下一轮 context 的 next actions。

这类提示不改变安全策略，只改变用户和模型对策略边界的理解。正确 UX 是“告诉用户怎么继续”，不是静默停在 L4 False。

当前已经有初版，但仍需 Kali 实测打磨。

## 18. LLM Provider 设计

### 18.1 统一接口

模型通过 `LLMProvider` 抽象接入。当前主力：

- `deepseek_official`

预留：

- `ollama`
- local fallback

### 18.2 DeepSeek

DeepSeek 使用官方 API 路径：

```text
https://api.deepseek.com/chat/completions
```

配置字段：

- `provider`
- `base_url`
- `api_path`
- `model`
- `auth_env`

### 18.3 本地模型

Ollama / DeepHat 当前不是主线。设计目标是后续同一 run state、同一 tool registry 下切换 provider，比较模型调用、失败和效果差异。

## 19. 报告设计

### 19.1 输出

当前由 `agent/reports/writer.py` 输出：

- `run-state.json`
- `report.md`

### 19.2 报告内容

报告包含：

- mode。
- target input。
- selected target。
- phase。
- LLM turns。
- tool executions。
- L1-L5 success levels。
- services。
- hypotheses。
- loaded skills。
- recommended skills。
- human gates。
- next actions。
- recent observations。
- resume guidance。

### 19.3 L1-L5

- L1 Discovery：服务发现。
- L2 Hypothesis：漏洞假设。
- L3 Attack Surface：攻击面验证证据。`validation_evidence_seen` 只表示出现支持证据，`validated` / `confirmed` 才表示 check 或 proof 正向确认；它意味着某条候选路径已经被工具验证到值得继续打通，而不是已经拿到控制权。
- Command Primitive：目标执行过至少一条命令并留下硬证据，例如目标源地址 OOB callback、目标侧 marker 或等价迹象。它证明 blind command execution，但没有反馈型控制通道。
- L4 Control：反馈型控制 / session。只有真实 session、远程命令输出、目标身份输出、从选中目标地址读回的目标侧 proof file、可控 WinRM/RDP/SMB/session 证据等能点亮 L4；banner、credential-only、exploit attempted、generic payload proof-pending、OOB callback、模型写的说明都不算。
- L5 Impact：影响验证。L5 的目标是可观测影响，包括服务停止/崩溃、DoS、关机、重启、文件/数据影响、格式化/删除类效果或前后状态变化。`crash_confirm` 下需要人工确认，`full_lab` 下授权 scope 内可直接执行并审计。L5 不要求 L4 必然为 true；如果已经有 Command Primitive，也可以直接尝试影响并用 before/after 证据验证。

L4 证据在实现上分为两类。第一类是强交互通道，例如 Metasploit session、WinRM/SMB/RDP 可执行命令、`target_shell_command` 解析出的远程命令输出。第二类是目标可读 proof file：模型通过 exploit 或远程命令让目标产生文件，再由 Kali 对选中目标地址发起读取，例如 `curl http://target/pwn.txt` 返回 `whoami`、`hostname` 或 marker。这类证据必须能绑定到当前 selected target；单纯本地 shell 打印 `PWNED` 不能点亮 L4。blind RCE 的 OOB callback/listener 单独归入 Command Primitive，并且 source IP 必须与目标匹配。Metasploit `cmd/*/generic` 的 “no session was created” 在 v0.54 后会记录为 `metasploit_command_proof_pending`：它说明命令 payload 可能已投递，但还需要 proof 验证；如果 proof 是 OOB callback，则点亮 Command Primitive；如果 proof 是远程输出或目标可读 readback，则点亮 L4；如果随后观察到服务停止或其它 before/after 状态变化，则可以点亮 L5。

不同 risk mode 不应追求同样层级。
### 19.4 通用 Proof-Loop 证据状态机

v0.60 起，系统在 L3 到 Command Primitive / L4 / L5 之间加入通用 proof-loop 状态机。它不是漏洞利用自动流程，也不是针对某个当前靶机的快捷路径，而是一个证据裁判和纠偏层：LLM 仍然决定测试哪个攻击面、查哪个模块、写什么脚本、构造什么 payload、用什么监听器、何时转向 session 或 L5；系统只把工具输出中的阶段和失败原因结构化，避免模型把“本地脚本错”“监听端口占用”“输入点没触发 lookup”“目标没取 payload”“目标取了 payload 但命令没回证据”“已经造成 before/after 影响”混成一个模糊的 no-session。

proof-loop 的阶段字段包括：

- `listener_ready`：Kali 侧监听器或 HTTP server 已启动。
- `trigger_sent`：PoC、模块或脚本已经向目标发送触发请求/数据包。
- `jndi_lookup_seen`：LDAP/RMI/JNDI 等 lookup listener 被目标源地址命中。
- `payload_fetch_seen`：目标源地址访问了 payload / XML / 配置 / `.class` / staged 资源。
- `proof_callback_seen`：目标源地址访问了 proof / callback / marker / command path，说明已有 blind Command Primitive。
- `impact_observed`：工具输出或 before/after 观察显示服务、端口、文件、进程或网络状态发生影响。

失败原因字段包括：

- `listener_port_busy`：监听端口被占用，应查看/kill 旧 job 或换端口。
- `local_artifact_path_error`：helper 路径或 cwd 错误，应修 artifact 路径再跑。
- `helper_script_error`：脚本 traceback / SyntaxError，应修脚本而不是判目标不可利用。
- `input_sink_not_found`：触发请求没有到达 lookup/listener。对 Log4j/JNDI 或其它 logged-input bug，模型应继续枚举真实被记录、插值或反序列化的输入点，例如 path、query、常见 header、自定义 header、body/form/json 字段和日志中出现的字段。
- `jndi_lookup_without_payload_fetch`：lookup listener 已命中，但没有看到 class/payload fetch 或 command proof，应检查 helper codebase URL、class server、class name/path、Java trust 设置和 helper 输出。
- `no_payload_fetch_or_callback`：监听和触发后没有目标 fetch/callback，应调试触发包、payload URL、listener 可达性或参考可靠源码。
- `payload_fetch_without_command_callback`：目标取了 payload 但没有 command proof，应简化命令、修 quoting/environment 或改 proof 方法。

这些 finding 进入 Observer、AttackPathRecord、Critic 和 Orchestrator 后，会产生 `primary_proof_loop_required` 或 proof-loop follow-up 反馈：在 L3 已有候选路径且 Command Primitive / L4 未达时，系统会阻止无关 broad enumeration、凭据漂移或提前报告，但允许 `tool_search/tool_detail/resource_read`、`local_file_write_artifact/read`、`python_probe_runner`、`kali_bash_exec/status/kill`、Metasploit session/workspace、目标命令输出和 materially changed command proof。这样系统不替 LLM 写 exploit，但能像 coding agent 的测试 harness 一样告诉模型“这次失败是脚本错、监听错、触发错、payload 内容错，还是已经拿到命令 primitive 应该推进 L5”。

### 19.4.1 发现覆盖与失败修复反馈

高阶测试不能因为第一个强信号出现就过早锁死攻击面。`rustscan_fast_ports` 和 `masscan_fast_ports` 是快速端口发现器，不是完整服务枚举结论；它们必须接 `nmap_scan` / `nmap_service_scan` 的 service/version follow-up。若 follow-up 只覆盖快扫已经看到的少量端口，它只能证明这些端口的服务信息，不能证明没有遗漏 `8080`、`8443`、`9000` 等非标准 Web 服务。因此在 L3 分支选择前，Critic 和 Orchestrator 都要求 broad TCP 或等价全端口服务发现，并要求每个 HTTP/HTTPS/非标准 Web host:port 都有 `curl_http_probe`、`whatweb_fingerprint` 或 `httpx_probe` 的显式指纹。缺口会以 `service_discovery_coverage_required` 或 `attack_surface_selection_deferred_for_discovery` 反馈给 LLM，而不是弹出不完整的攻击面菜单。

v0.65 起，该规则不再只是 advisory。Observer 会从当前 `RunState` 派生 `AttackWorkOrder`：选中目标产生 `broad_port_discovery`，开放端口产生 `service_fingerprint`，HTTP/HTTPS/非标准 Web 端口产生 `http_fingerprint`，高价值指纹但缺 reasoning 的服务产生 `hypothesis_synthesis`，明确 CVE hypothesis 产生 `hypothesis_validation`。v0.71 后硬 work order 只覆盖发现层：`broad_port_discovery`、`service_fingerprint`、`http_fingerprint` pending 且尚未选择攻击面 focus 时，Orchestrator 会在工具执行前拦截无关的 validation/RCE/impact/credential/report 请求，返回 `mandatory_work_order_required`。`hypothesis_synthesis` 是 L2 advisory，不硬拦截；`hypothesis_validation` 是候选选择后的验证/通道确认建议，不阻止菜单出现。该反馈不计入 attack path retry，也不会让 exploit/credential path exhausted。这样系统保证发现覆盖，同时避免普通服务标签把高置信漏洞候选拖进预算黑洞。

`attack_chain.service_lifecycle_ledger` 用于向 LLM 展示每个服务当前卡在哪个阶段：`open -> service_fingerprinted -> http_fingerprinted -> hypothesis_generated -> validation_attempted -> L3_validated`。`attack_chain.ttp_playbooks` 则提供通用漏洞族工作流，例如 logged-input lookup RCE、协议/反序列化 RCE、Web 管理面、Broker/MQ、Windows remote access。`attack_chain.agent_role_workflow` 把单模型多角色流程显式化为 Recon Cartographer、Vulnerability Analyst、Exploit Engineer、Proof Engineer、Evidence Judge、Operator Liaison，帮助模型判断下一步应补发现、补假设、修 PoC/proof-loop、判证据来源，还是在正确分支点询问操作者。TTP playbook 和 role workflow 只定义证据序列、职责和失败分类，不包含当前靶机专用 exploit shortcut；模型仍需要基于真实指纹、工具输出、源码/模块和 proof-loop 自己生成验证策略。

工具调用错误也必须是可修复反馈，而不是目标失败。动态 `tool_call` 外层 JSON 解析失败时，系统产生 `tool_call_argument_repair_needed`，携带 parser error 的字符位置、附近片段、常见原因和推荐改写方式。典型原因包括未转义双引号、把多行 Python/PowerShell/shell 直接塞进 JSON 字符串、JSON 被截断、或把真实工具参数放进错误外层包装。推荐动作是写入 run-scoped artifact，再用对应执行工具引用 artifact。

执行层失败会产生 `tool_exec_failure_feedback`，并至少携带 `failure_class`、exit code、cwd、command_preview、stdout/stderr 预览和 artifact 路径。当前失败分类包括 `dependency_missing`、`file_not_found`、`script_traceback`、`shell_syntax_error`、`timeout_interactive`、`path_mismatch`。这些分类属于本地执行面或模型构造问题，不点亮 L3，不扣当前 attack path retry，也不会把路径标记为 exhausted；Observer 只把修复建议加入 `next_actions`，AttackPathRecord 保持 active，LLM 下一轮应修依赖、修脚本、修 quoting、确认 artifact 路径或改用 background job 后重试同一 proof-loop。

### 19.5 Operator Decision 分支选择

当同一目标同时暴露多个可验证攻击面时，系统不应让模型在多个路径之间无约束漂移，也不应要求操作者在测试开始前猜到具体 CVE。高阶模式下可以启用 `--interactive-attack-surface`：Agent 先完成扫描、假设和 L3 验证，随后如果 `attack_surface_queue` 中有多个候选，运行时会产生一个明确的人工分支节点。

该分支节点有三层语义：

- `attack_surface_selection_branch` checkpoint：选择前的可恢复点。以后可以 resume 回来选择另一条攻击面。
- `attack_surface_selection_required` 事件：CLI/start 展示候选列表，操作者按编号、service、CVE、title 或 id 选择。
- `operator_attack_surface_selected` event delta：操作者选择被追加到 LLM conversation 尾部，模型下一轮能显式看到“接下来聚焦这个服务/CVE/path”。

选择后，`attack_surface_focus` 会进入 context 和报告。它只约束控制/RCE/影响类动作的方向；工具搜索、schema/detail/source、资源读取、session/workspace 状态查询、bash job 状态读取仍然允许。若模型请求明显偏离所选攻击面的控制类工具，系统返回 `attack_surface_focus_deferred`，让模型重新规划。非交互场景可以用 `--attack-surface-focus` 在候选出现时自动匹配，但这是自动化/回放能力，不是主交互设计。

攻击面选择不是唯一的人工分支。系统还支持两个后续 operator decision：

- `control_strategy_selection_branch` checkpoint：已有 Command Primitive 或反馈型 L4 后的可恢复点。操作者可以选择 `feedback_session_first`、`command_primitive_then_impact` 或 `parallel_minimal_proof`。选择结果以 `operator_control_strategy_selected` 追加给 LLM，告诉模型接下来是优先追求 session/远程命令输出，还是接受已证明 primitive 后推进 L5，或两者并行尝试。
- `l4_command_selection_branch` checkpoint：操作者选择 `feedback_session_first` 且反馈型 L4 已建立后的可恢复点。操作者输入目标侧命令，例如 `whoami`、`hostname`、`ipconfig` 或其它授权命令。选择结果以 `operator_l4_command_selected` 追加给 LLM，告诉模型通过当前 L4/session/control channel 执行原始命令并返回靶机侧输出；该分支不是 L5 impact。
- `impact_goal_selection_branch` checkpoint：已有 Command Primitive 且操作者已在 post-primitive direction 中选择/允许推进 L5 时的可恢复点。若操作者选择 `feedback_session_first`，该分支不会提前出现。操作者可以选择 `stop_selected_service`、`write_marker_file`、`restart_or_reboot`、`crash_or_dos`，也可以输入自由文本目标，例如 `custom: open calc.exe on target desktop` 或中文描述。选择结果以 `operator_impact_goal_selected` 追加给 LLM，告诉模型本次影响验证要围绕哪个目标收集 before/after、机器日志或 operator visual confirmation 证据。

这些选择都不是 hidden state。`RunState`、`runtime_delta`、`attack_path_manager`、report 和 transcript 都会携带瘦身后的 operator decision。LLM 在下一轮会直接看到“操作者选择了什么、为什么、如何继续”，而不是只看到一个内部布尔标记。CLI/start、配置文件和 Workbench 都应能表达这三类选择；非交互字段用于自动化/回放，交互字段用于在运行时暂停、显示候选、等待操作者确认。

## 20. 安全设计

安全设计是代码强制层，不依赖模型自觉。

核心机制：

- allowlist。
- denylist。
- 单 run 最大目标数。
- target selection。
- risk mode。
- human gate。
- dynamic risk evaluation。
- command template 约束。
- secret redaction。
- Metasploit output redaction。
- evidence / transcript 审计。

这里的安全边界不是“默认禁止模型使用工具或写 shell”，而是“把高风险能力放在正确模式和确认流里”。例如 `local_shell_command` 可以安装依赖、运行 helper script、发起 Kali 到目标的组合命令；`target_shell_command` 可以承载 Python、管道、远程命令执行和 L5 影响命令。二者都不靠隐藏能力来限制模型，而是由 `standard_verify` 阻断 L4/L5 语义，`rce_confirm` 对远程命令执行 gate，`crash_confirm` 对影响验证 gate，`full_lab` 在授权 scope 内直接允许并完整审计。

明确禁止：

- 未授权公网扫描。
- 第三方目标测试。
- 绕过 scope。
- 绕过 gate。
- 持久化、传播、隐蔽、逃避检测能力。
- 绕过 MCP 注册工具接口直接执行未记录命令。需要 Kali 侧组合能力时应走 `local_shell_command`；需要显式目标元数据和目标证据语义时应走 `target_shell_command`。二者都必须被 mode/gate、证据、parser 和报告追踪。

## 21. 测试策略

### 21.1 单元测试

覆盖：

- 配置解析。
- scope 校验。
- risk mode。
- tool command 构造。
- parser。
- state update。
- report。
- session / checkpoint。
- MCP descriptors。
- skills。
- tool registration。
- CLI 参数传递。

当前文档所依据的基线是：

```text
320 passed
```

这次基线覆盖了 append-only prompt/cache、MCP bootstrap 工具面、`kali_bash_exec/status/kill`、primary control path、L4/L5 budget guard、动态 `tool_call` 多行 JSON 错误提示、WinRM/netexec 命令证据 parser、wizard UTF-8/ASCII fallback。v0.53 之后还覆盖 Metasploit Windows CMD option quoting、generic command proof-pending、目标可读 HTTP proof file 点亮 L4、本地 `PWNED` 不误判 L4、尾部 `&` listener 自动转受管理 background job，以及 critic 不在 RCE proof 工作流中误触发凭据候选提醒。v0.54 进一步覆盖 OOB callback 只点亮 Command Primitive、L5 可由 blind command primitive 直接推进、报告展示 `impact_without_session`。v0.55/v0.56 覆盖 ActiveMQ 人工基线 parser、hidden operator-only 工具阻断、before/after 端口状态点亮 L5、shell 重定向写本地 `evidence_summary/report/final` 类伪证据防护、tool feedback 瘦身和 transcript cost diagnostics。v0.57 覆盖 prompt-safe resource/tool_detail/current-context slimming 和 suffix-token compaction。v0.58 覆盖通用 proof-loop 状态机、阶段化失败原因、proof-loop guard/critic、Metasploit 空 action 参数修复，以及 python/kali bash proof 解析去重。当前最新主机侧结果以后仍以最新测试结果为准。

### 21.2 Kali 集成测试

应验证：

- venv 和 entrypoint。
- doctor / inventory。
- safe_recon。
- standard_verify gate 后继续。
- MCP tools/resources/prompts。
- skill export/search/load。
- run resume。
- TUI / Workbench 基础可用性。
- Metasploit RPC check。
- report / bundle。
- L3 attack-surface evidence 后 primary control path 是否出现。
- L4/L5 reserve 是否把低优先级动作延期，并推动 session/control/impact 闭环。
- DeepSeek `prompt_cache_hit_tokens/prompt_cache_miss_tokens` 是否和 `prompt_profile_v2_append_only` 诊断一致。

### 21.3 回归测试

每个真实 bug 应尽量补：

- fixture。
- 单元测试。
- 文档状态更新。

典型 bug：

- 入口参数没传到 RunIntent。
- parser 判断错。
- gate 后没有继续执行。
- 模型重复请求 blocked tool。
- context 过度裁剪导致模型丢目标。
- session resume 丢 registry 或 scope。

## 22. 当前已知成熟度差距

### 22.1 Parser

现状：

- nmap XML 优先。
- 其它工具有部分文本 parser 和 generic parser。

目标：

- 真实 Kali 输出 fixture 覆盖主力工具。
- 优先结构化输出。
- parser failure 可诊断。

### 22.2 TUI / Workbench

现状：

- 已有 run browser 和 Workbench 初版。

目标：

- 像成熟 agent CLI 应用一样完成新建、运行、gate、resume、skill、报告全流程。
- 提供稳定交互和清晰状态面板。

### 22.3 Skills

现状：

- 支持 export/search/load。
- 模型可见 `skill_search` / `skill_load`。

目标：

- 成功 run 自动形成更高质量技能。
- skill loading 与 phase / service / CVE / tool sequence 更精确匹配。

### 22.4 MCP

现状：

- 主 loop 已经通过 MCP Tool Client 调用 `tools/list` 和 `tools/call`。
- `in_process` 是默认最快路径。
- `stdio` 子进程 JSON-RPC 和 `remote_http` HTTP JSON-RPC 是同一 MCP service 的外部连接形态。
- `run`、`runs resume`、`start` 应使用同一套 `RunConfig` 字段切换 MCP client。

目标：

- Workbench 表单和后端参数完全对齐同一套 MCP client 配置。
- 对 `stdio` / `remote_http` 做完整 Kali 实测和回归，确认 run_id、scope、mode、gate、session、evidence 都不分叉。
- 后续补认证、远程部署边界和更接近官方 MCP client/server 生态的兼容性。

### 22.5 Metasploit

现状：

- console 和 RPC 都有 adapter。
- session state 写入 SessionStore。

目标：

- 更多模块 check fixture。
- RPC session 操作验证。
- Workbench 中更清晰展示 check / session / workspace。

### 22.6 上下文与记忆

现状：

- 手写可审计三层上下文和五段压缩。

目标：

- 接 provider tokenizer。
- 更强语义记忆。
- 更细 tool-output summarizer。
- 更接近成熟 coding agent 的长期任务恢复体验。

## 23. Bug 修复原则

当实现行为与本文不一致时，优先按本文修代码，而不是降低设计目标。

例子：

- 如果 `standard_verify` 仍以 `safe_recon` 运行，应修入口参数传递。
- 如果漏洞假设来自硬编码规则，应移除规则，改为 LLM-driven hypothesis。
- 如果模型重复撞 blocked tool，应增强 context feedback 和 critic，而不是把流程固定死。
- 如果工具结果没有进 SessionStore，应补 session event / checkpoint，而不是只写 evidence。
- 如果 MCP 旁路主 loop，应修回 `RunOrchestrator -> MCP Tool Client -> MCP tools/call` 主路径。
- 如果新增工具只能靠手写命令，应补 registry / policy / parser / MCP descriptor。

## 24. 后续演进路线

短期：

- 修 Kali 实测 bug。
- 补 parser fixture。
- 修 TUI / Workbench 使用问题。
- 验证 standard_verify gate 后继续。
- 验证 Metasploit RPC check。

中期：

- 完善 skills 质量。
- 扩展 MCP server。
- 增强 context / memory。
- 增强报告和 ATT&CK / CVE 映射。
- 完成更多工具 adapter。

长期：

- 支持多模型对比。
- 支持本地模型替换。
- 支持多 agent 分工。
- 支持更成熟的可视化工作台。
- 支持完整实验统计和 CoLoR 对比。

## 25. 设计基准一句话

NetSec Agent 的目标不是“自动运行一串渗透命令”，而是“为大模型提供一个安全、可审计、可恢复、可扩展的 Kali 工具操作环境，使模型能在授权实验室内基于真实反馈自主完成攻击链推进”。

