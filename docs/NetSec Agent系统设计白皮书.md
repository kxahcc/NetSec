# NetSec Agent 系统设计白皮书

版本：当前架构基线  
定位：面向开发者、维护者和研究者的完整系统设计说明。  
当前状态：NetSec Agent 已形成 LLM-first harness 的主设计闭环。系统不追求固定漏洞脚本，也不把静态 parser 当最终裁判；它把 Kali 工具、Metasploit、临时 PoC/helper、证据存储、状态机、人工分支和报告生成组织成可恢复的测试环境，让 LLM 负责判断与利用，让 harness 负责边界、证据、覆盖率、交互分叉和成本控制。Command Primitive、反馈型 L4、L5 Impact 是并列证据层；主 planner 或 Result Analyst 必须用 `evidence_judgements` 显式说明证据是否达标，harness 只做目标匹配、证据引用、本地伪证据和风险边界等最小校验后推进状态。  
安全边界：仅用于用户自有、授权、隔离的本地 VM 实验室。

## 1. 设计结论

NetSec Agent 的核心设计是一个面向网络安全实验的 LLM-first Agent harness。它不是“自动运行一串渗透命令”的脚本，也不是把漏洞利用流程写死的 pipeline，而是把真实工具执行、证据保存、状态推进、人工分支、失败修复和报告生成变成可审计的运行环境。代码侧提供工具服务、安全策略、上下文压缩、状态管理、证据落盘和用户交互；模型侧基于真实反馈动态选择工具、形成漏洞假设、调整参数、处理失败、判断证据、推进阶段并生成报告。

可以概括为：

```text
LLM 做判断与利用，harness 做边界、证据、覆盖率、分支和成本控制。
```

这套设计的竞争力来自几个组合点：

- 主模型参与全流程，而不是只在某一步选择工具。
- 工具面按 MCP 语义组织，Kali 能力、Metasploit、脚本 runner、文件 artifact、持久 shell 都回到同一执行与审计通道。
- 每次工具输出都有 raw artifact、parser fact 和 ObservationPacket；目标相关、高价值或 parser 不确定的输出再进入 Result Analyst 判读，避免静态摘要漏掉关键事实，同时不破坏 prompt cache。
- 每个服务维护 attack-chain ledger，保证发现覆盖、L2 假设、L3 候选和后续通道确认不会互相污染。
- Command Primitive、L4 Control、L5 Impact 不强制线性递进，blind command primitive 可以直接推进 L5，反馈型 L4 仍作为独立目标。
- L3 攻击面选择、post-primitive 方向、L4 命令、L5 影响目标都是可恢复、可分叉、LLM 可见的 operator decision。
- Policy 层执行 scope、risk mode、denylist、human gate 和审计，但不靠狭窄 allowlist 阻断模型的合理测试能力。
- 上下文采用稳定前缀、append-only delta、raw artifact 外置和阶段边界 compaction，目标是在不牺牲工具能力的前提下降低 token 成本。

本文是当前目标行为的基准。后续实现 bug、测试不稳定或 UI 行为不一致，应优先回到本文描述的架构原则修正，而不是降低 Agent 的设计目标。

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
    H -. "candidate defer / transition review" .-> U["Flow Judge"]
    U -. "allow / defer / evidence judgement" .-> B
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
  -> Critic / Flow Judge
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

- `agent/core/flow_judge.py`
  - 作为流程语义子 agent，审查 candidate defer、control transition 和 evidence judgement；只有语义判断确认为跑偏、重复无进展或跳过必要分支时才建议 defer。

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

- `configs/runtime.defaults.yaml`
  - V2 runtime profile、run、scope、LLM、Knowledge/联网搜索、Tool Runtime、integration 和 report 配置。

- `configs/tool-registry.yaml`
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
- Tool Output Analyst：在目标相关、高价值或不确定输出上读取受限长度的原始 stdout/stderr 和 parser 初判，产出结构化证据；它不执行工具、不替 Planner 规划攻击链，也不把分析调用追加进主 planner transcript。
- Flow Judge：在系统准备 defer 工具调用、处理 control transition 或合并证据 judgement 时做语义判断；它用于减少静态 focus/budget 规则误伤，而不是每轮替主模型重新规划。
- Observer：合并 parser 与 Tool Output Analyst 的 findings 并更新状态。
- Critic：工具反馈后的轻量二次判断，帮助处理失败、切阶段、请求 gate 或停止。

这些角色已经是当前 harness 的设计分工。它们可以由一个主模型在不同上下文中扮演，也可以由 Result Analyst 这类子模型调用承担局部任务；将来若拆成多进程或多 provider，也应保持同一证据、状态和审计边界。

### 5.5 Attack-chain harness 主链路

Attack-chain harness 的主职责是维护覆盖率、状态、证据、交互分支和成本控制，而不是用静态 parser 替模型判断漏洞。每个 open service 都进入独立 lifecycle：Observed service、Service fingerprinted、HTTP fingerprinted、L2 judged、Hypothesis queued 或 no clear hypothesis、L3 validation、Channel proof pending、Command Primitive、L4 feedback control、L5 impact。第一个 L3 候选不能遮蔽其它未完成 L2 判读的服务；但普通服务若没有高置信风险假设，也不应被硬推到 L3 造成空转。

工具输出先写唯一 raw artifact 和 artifact index；parser 只做低成本索引；Result Analyst 对目标相关输出做二次判读；主 agent 接收 ObservationPacket，包括 key facts、analyst findings、work order updates、coverage gaps、next exact tool calls 和 raw artifact paths。raw stdout/stderr 不进入主 prompt，需要时由模型按路径选读。

L3 focus、post-primitive control strategy、L4 command 和 impact goal 都是运行时 checkpoint 分支。L4 与 L5 不强制递进：blind command primitive/OOB proof 可以进入直接 L5 impact 分支，反馈型 L4 仍作为 session 或远程输出目标；若操作者选择 L4 then L5，则先完成 L4 命令输出交互，再进入 L5 影响目标交互。

## 6. MCP 工具服务设计

### 6.1 为什么需要 MCP 化

用户的目标是把 Kali 环境变成统一工具服务，而不是让主 loop 直接调用一堆 Python adapter。由于本项目没有依赖 LangChain、LangGraph 这类现成编排框架，工具调用、协议桥接、风险控制、证据落盘和状态恢复都必须在 harness 内手动实现。MCP 化的价值就是把“模型调用工具”从一个 Python 函数调用问题，提升成明确的工具服务边界：

- 模型侧看到的是稳定的 function calling 接口。
- Agent 侧维护的是 MCP `tools/list`、`tools/call`、`resources/read`、`prompts/get` 语义。
- 工具侧仍回到本地 `ToolRegistry`、`PolicyEngine`、`ToolExecutor`、parser、Observer、EvidenceStore 和 SessionStore。

因此 MCP 在这里不是外部框架装饰，而是自研 Agent harness 的工具总线。它解决的是“LLM 想做动作”和“Kali 上真实执行动作”之间的协议、审计和安全边界问题。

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

从实现角度看，MCP 工具调用经过四次转换：

```text
ToolSpec
  -> MCP tool descriptor
  -> DeepSeek / OpenAI function schema
  -> model tool_call
  -> MCP tools/call
  -> registered tool execution
```

这条链路的核心技术点是“模型接口和执行接口分离”。模型可以用 function calling 生成结构化参数，但真正执行前必须重新进入 `tools/call`，再由 policy、scope、risk、executor、parser 和 evidence 层处理。这样既保留了 function calling 的可控参数形态，又避免模型 tool call 成为绕过 harness 的直接执行通道。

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

当前默认不是把所有 Kali 工具完整 schema 都直接暴露给模型，而是采用 bootstrap tool 模式：稳定暴露少量工具发现和调用函数，例如 `tool_search`、`tool_detail`、`resource_read`、`prompt_get`、`tool_call`。模型先检索能力，再按需读取某个工具的完整 schema，最后通过 `tool_call` 调用真实注册工具。

这个设计有三个目的：

- 降低 token 成本：避免每轮把几十个工具完整 schema 塞进 prompt。
- 保持缓存稳定：bootstrap function schema 在同一 run 中基本不变，利于 prefix cache。
- 保持工具开放性：模型仍能发现和调用完整工具面，而不是被阶段性隐藏工具误导。

因此 function calling 在本系统中不是“所有能力一次性列给模型”，而是“稳定控制函数 + MCP 工具资源 + 按需详情 + 统一执行入口”的组合。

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

工具能力由 `configs/tool-registry.yaml` 声明，加载为 `ToolSpec`。核心字段：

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
| Web 扫描与验证 | `nikto_web_scan`, `nuclei_fingerprint`, `nuclei_safe_templates`, `sqlmap_safe_probe`, `wpscan_fingerprint` | `web_enumeration`, `vulnerability_hypothesis`, `validation` | low 到 high | 指纹类和验证类拆开。`nuclei_fingerprint` 允许 safe recon；`nuclei_safe_templates` 和 `sqlmap_safe_probe` 属于验证能力，通常需要 `manual_review` 和 gate。 |
| Windows / SMB 枚举 | `smbclient_enum`, `enum4linux_ng`, `netexec_protocol_enum` | `service_enumeration`, `validation` | low 到 high | 用于 SMB share、匿名访问、域/主机信息、协议能力等枚举。`netexec` 风险更高，必须让 policy 决定 gate。 |
| Windows 连接检查 | `xfreerdp_connect_check`, `evil_winrm_connect_check` | `validation`, `rce_confirmation` | high 到 critical | 用于实验室授权凭据或会话验证。`evil-winrm` 被视为 session / RCE 类能力，不应在低模式中出现实际连接。 |
| 知识查询 | `searchsploit_lookup`, `metasploit_module_search`, `metasploit_module_info`, `metasploit_module_options` | `vulnerability_hypothesis`, `validation` | low | 帮助模型把服务版本和已知漏洞知识连接起来。它们不直接证明漏洞存在，只提供候选路径和模块信息。 |
| 验证与 exploit 框架 | `metasploit_check`, `metasploit_module_run`, `metasploit_console_rpc`, `metasploit_exploit` | `validation`, `rce_confirmation`, `impact_validation` | high 到 critical | `check` 与 `info` 分离，`run/exploit/session` 根据参数动态升风险。RPC 输出清洗后进入上下文，状态写入 SessionStore。 |
| Metasploit 状态 | `msfrpcd_status_check`, `metasploit_workspace_state`, `metasploit_session_list`, `metasploit_session_action` | `vulnerability_hypothesis`, `validation`, `rce_confirmation`, `impact_validation`, `report` | low 到 critical | workspace、job、session 不是旁路状态，必须进入 run session。session/workspace 是通道确认、L4/L5 判断和报告的重要证据载体，在 proof/impact 阶段会被 salience ranking 优先保留。session action 属于 critical，不能被普通验证模式绕过。 |
| Skills 记忆 | `skill_search`, `skill_load` | `service_enumeration`, `web_enumeration`, `vulnerability_hypothesis`, `validation` | low | 让模型显式检索和加载过往成功经验。Skill 只提供上下文建议，不能绕过当前 mode、scope 或 gate。 |
| 工具发现 / 注册 | `tool_inventory_query`, `tool_registration_propose`, `tool_registration_enable` | 全阶段或枚举/验证阶段 | low | 让模型知道 Kali 装了什么，并启用已审核模板。库存会轻量暴露 Java/Maven/JNDI helper 等 specialized helpers，例如常见路径下的 marshalsec/Rogue-JNDI/JNDIExploit jar；这些不是漏洞专用 adapter，仍需通过受控 Kali 执行面启动。未知工具只能 proposal，不能自动变成任意目标测试命令。 |
| 本地辅助 / Kali 执行面 | `local_shell_command`, `local_file_read`, `local_file_list`, `local_file_write_artifact` | 全阶段或 report | low 到 critical 动态判定 | `local_shell_command` 是 Kali 侧通用执行面，可用于环境检查、依赖安装、helper script、pipeline，以及从 Kali 发起的目标相关命令。它不是绕过 harness 的裸 shell，仍通过 MCP、Policy、EvidenceStore 和 SessionStore；命令语义如果构成 RCE/control 或 L5 impact，会按当前 mode/gate 动态升级风险。`local_file_write_artifact` 可写 helper artifact 或运行材料，但写文件本身不参与 L4/L5 成就判定。 |
| 持久 Kali Operator Shell | `kali_bash_exec`, `kali_bash_status`, `kali_bash_kill` | 全阶段，重点是 `validation`, `rce_confirmation`, `impact_validation` | medium 到 critical 动态判定 | 这是面向 LLM 自主测试的持久 Bash 能力。相比一次性的 `local_shell_command`，它保留 `session_id`、cwd/env、stdin、后台 job 和 job log，适合安装依赖、写脚本、启动监听器、等待回连、反复修改 PoC、做 before/after 观察。它仍是注册工具和 MCP function call，不会绕过 scope、mode、gate、timeout、脱敏、evidence 或 session 审计。 |
| 通用目标命令 | `target_shell_command` | `validation`, `rce_confirmation`, `impact_validation` | high 到 critical 动态判定 | 当显式 target metadata 有助于证据追踪时，模型可以用此能力在授权目标上组合 Kali 工具、Python helper、管道/链式 shell 命令来拿硬证据。它同样是 MCP function call，受 scope、mode、gate、timeout、脱敏、evidence/session 审计约束。RCE/control 类命令需要 `manual_review` 或 `open_mode`；关机、重启、删除、格式化、服务停止等 L5 影响类命令需要 `manual_review` 或 `open_mode`。 |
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

当前还没有把这些能力抽象成一个代码层统一 `ControlChannel` 类型。设计上，Metasploit session、WinRM/SMB/RDP one-shot 命令、`target_shell_command` 和 `kali_bash_exec` 都应被视为“可能形成控制通道或影响通道的执行面”；实现上仍由各自 parser、Result Analyst 和主模型的 `evidence_judgements` 共同给出证据判断。未来可以把“能否 exec command、能否观察输出、能否造成 before/after impact”抽成显式 `ControlChannel`，让报告和 retry manager 用统一接口看待不同通道。

主控路径与预算保护负责防止模型在已形成 L3 攻击面后继续把大量回合花在泛化枚举上。`attack_path_manager` 会从真实 finding、hypothesis 和 attack-chain ledger 中选择最强 L3 路径，形成 `primary_control_path` 摘要；`RunOrchestrator` 维护 L4/L5 budget reserve，在剩余回合不足且 Command Primitive / L4 / L5 仍缺失时，把低优先级 broad enumeration、无关内容发现和提前报告延期为结构化 feedback。这个机制不替模型选择 exploit，只把“已验证攻击面出现后，预算应优先留给通道确认和影响闭环”变成运行时可见、可审计、可测试的 Agent 行为。

运行时 operator decision 分支用于解决“用户测试前不知道会扫出什么 CVE”的问题。Agent 先正常推进 L1/L2/L3；当 `attack_surface_queue` 形成一个或多个强 L3 候选时，系统写入 `attack_surface_selection_branch` checkpoint，并暂停让操作者确认一个服务/CVE/path。选择结果写入 `attack_surface_focus_selected` checkpoint，并以 `operator_attack_surface_selected` event delta 追加给 LLM。之后模型仍自己决定查什么工具、写什么脚本、怎么验证 Command Primitive/L4/L5；系统把疑似偏离所选攻击面的控制/影响类动作整理成 candidate defer，由 Flow Judge 语义判断是否真需要延期。

同一设计还覆盖后续分支，但它们不在 L3 后立刻触发。攻击面选择后，模型必须先在所选服务/CVE/path 上完成通道确认：通过 session、远程命令输出、目标可读 proof、目标源地址回连或最小可观测影响证明 Command Primitive / L4。只有已有 Command Primitive 或反馈型 L4 后，才启用 post-primitive direction 选择：只走反馈型 L4、直接用已证明 primitive 推进 L5，或 L4 then L5。若选择 L4 且反馈型通道已建立，系统进入 `l4_command_selection_branch`；若选择直接 L5，系统进入 `impact_goal_selection_branch`；若选择 L4 then L5，系统先完成 L4 命令分支，再进入 L5 影响目标分支。若 L4-first 尝试不可用，必须由 Flow Judge 语义释放后才转入 L5 目标选择。这些分支 checkpoint 都不被覆盖，所以同一 run 可以 resume 回任一分支点，选择另一条攻击面、另一种后续方向、另一条 L4 命令或另一种影响目标。

`attack_surface_queue` 和操作者菜单必须拆开。内部队列可以包含 L2 candidate、observed service、hypothesis、attack path 和 parser finding，用于帮助模型发现和补验证；但 `attack_surface_selection_required` 只展示已经达到强 L3 的服务/CVE/path。普通开放服务、泛化工具路径、attempted 结果、认证失败、本地工具缺失都不能让用户选择。这样用户看到的是“已经有缺陷/漏洞证据、值得聚焦打通”的攻击面，而不是端口清单。

Log4j 这类漏洞体现了“服务指纹”和“漏洞假设”不能混为一谈。Log4j 是 Java 应用中的 logging/input-sink 漏洞，不是一个可从端口号直接识别的网络服务；因此 `8080 open`、`http-proxy?` 或 HTTP timeout 只会驱动更深指纹和 L2 判读，不会直接进入菜单。只有 JBoss/WildFly/Tomcat/Jetty/Spring/Servlet/Log4j/JNDI、`log4shell lab ok`、scanner 命中或 JNDI/OOB canary 等证据产生高置信 hypothesis 后，系统才把 `tcp:8080 / CVE-2021-44228` 作为 validation-ready 攻击面供操作者选择。选择该候选不等于 Command Primitive/L4/L5；LLM 随后仍要按 input-sink -> listener -> payload fetch -> command proof 的链路做通道确认。`nmap --version-all`、raw GET/HEAD、curl/whatweb/httpx 都是等价 HTTP fingerprint 证据来源；它们服务于覆盖率和假设生成，而不是把当前靶机写成端口特例。

### 8.4 工具结果如何进入状态

每个工具执行后都会形成 `ToolOutput`，先通过 parser 得到第一层 `parsed_findings`；如果输出目标相关、高价值、存在正向/假设信号或 parser 不确定，Tool Output Analyst 会补充第二层 LLM 判读 finding。Observer 根据合并后的 finding 类型更新状态：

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

`safe_mode`：

- 只做低风险侦察。
- 高风险工具直接 blocked。
- confirmation 不能越过 mode floor。

`manual_review`：

- 允许验证和较高噪声测试。
- 高风险验证需要 gate。
- critical / RCE / Crash 仍需专门模式。

`manual_review`：

- 普通测试默认可继续。
- RCE / critical 需要 gate。

`manual_review`：

- 普通测试默认可继续。
- Crash / DoS / critical 需要 gate。

`open_mode`：

- 授权 scope 内不额外 gate。
- 仍强制 scope、denylist、目标选择。

### 9.3 动态风险

某些工具的风险不只由工具 id 决定，还和参数有关：

- `nmap_scan` 的 `targeted_scripts`、`udp_light` 在 safe recon 下阻断，在 standard verify 起需要 gate。
- `metasploit_module_run` 若对 exploit module 执行 `run`，要求 `manual_review`。
- `metasploit_console_rpc` 若包含 exploit / session impact 命令，要求 `manual_review`。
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

这条原则是系统区别于传统扫描器的重要位置。扫描器可以输出端口、banner、版本、HTTP body、模块 check 结果；harness 可以维护每个服务的生命周期和 work order；但“这个证据是否足以形成高置信漏洞假设”“是否值得进入 L3 候选”“下一步验证应选 scanner、Metasploit、nuclei、OOB canary 还是手写 PoC”，必须交给 LLM 基于完整上下文判断。

代码侧真正要做的是提高 LLM 判断质量：

- 保证 L1 发现结果不遗漏明显服务。
- 保证每个开放服务至少进入 L2 judgement，而不是被第一个高危端口遮蔽。
- 给 HTTP-like 服务补充 `curl`、`whatweb`、`httpx`、raw request 等指纹来源。
- 把工具原始输出保存为 raw artifact，必要时让 Result Analyst 或主模型重新读取。
- 把参考 playbook 作为漏洞族知识提供给模型，而不是把当前靶机写成特例。
- 对没有高置信风险的普通服务输出 no clear hypothesis，避免硬耗预算。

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

完整数据流如下：

```text
tool output
  -> raw artifact
  -> parser facts
  -> Result Analyst judgement
  -> ObservationPacket
  -> LLM hypothesis / control payload
  -> Observer writes VulnerabilityHypothesis
  -> AttackWorkOrder queues validation or no-clear-hypothesis state
```

`AttackWorkOrder` 不负责制造漏洞结论。它只把“应该补什么证据”变成可执行任务账本：端口发现缺口、服务指纹缺口、HTTP 指纹缺口、L2 judgement 缺口、L3 validation 建议、通道确认建议。这样系统能约束发现覆盖率，同时不把普通端口强行推进到漏洞验证。

### 10.4 攻击链 / TTP 状态建模

漏洞利用不是“多试几个工具”，而是一个证据逐步增强的攻击链工程流程。本系统把每个服务的状态显式拆开：

```text
observed
  -> service_fingerprinted
  -> http_fingerprinted
  -> L2_judged
  -> hypothesis_queued | no_clear_hypothesis
  -> L3_validated
  -> channel_proof_pending
  -> command_primitive
  -> L4_control | L5_impact
```

这套状态不是 ATT&CK 的替代品，而是面向 Agent 执行的 TTP 工作账本。ATT&CK/CVE/漏洞族 playbook 提供“这类技术一般需要什么证据”；attack-chain ledger 记录“当前目标上的这个服务已经走到哪一步”。例如：

- Logged-input lookup RCE：需要找到真实输入 sink、启动 lookup/listener、观察 payload fetch、再确认 command proof。
- Broker/MQ RCE：需要协议指纹、版本或模块证据、最小 payload 触发、OOB proof 或 before/after 影响。
- Web 管理面：需要识别管理入口、认证边界、默认凭据或弱配置，再判断是否能转命令执行。
- Windows remote access：需要区分端口开放、认证成功、命令执行成功、远程输出可读。

这种设计使模型不是在一个模糊的 validation 阶段里自由漂移，而是在可见的攻击链账本上判断下一步缺哪类证据。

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

这三层上下文对应自研 harness 的三个问题：

- `stable_prefix` 回答“这个 Agent 永远如何工作”：任务边界、风险模式、工具服务协议、证据标准、输出协议。
- `session_recap` 回答“这个 run 到目前为止发生了什么”：已知服务、关键证据、失败摘要、操作者选择、开放问题。
- `working_window` 回答“下一轮模型最需要什么”：当前 phase、最新 observation、attack work orders、候选攻击面、可用工具状态、response contract。

这样做的原因是安全和成本都不能只靠 prompt 长度解决。模型需要足够上下文才能判断复杂攻击链，但每轮重发完整状态会破坏缓存并烧 token；过度裁剪又会导致模型忘记目标、scope、operator decision 或 proof-loop 卡点。因此上下文系统必须同时服务推理质量、缓存稳定和恢复能力。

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

当前 memory 不是黑盒向量记忆，而是显式的 salience ranking。原因是渗透测试 Agent 的错误往往来自“忘了刚刚哪个端口失败”“忘了用户选了哪个攻击面”“把本地脚本错误当目标失败”“重复读取低价值 banner”。手写 ranking 虽然朴素，但每一条保留或丢弃都能解释，适合当前研究阶段复盘。

记忆项优先保留：

- 与 selected target / attack surface focus 直接相关的 observation。
- 标记 L3、Command Primitive、L4、L5 的证据 judgement。
- 工具失败的可修复分类，例如 dependency missing、path mismatch、shell syntax error。
- operator decision 和 branch checkpoint。
- proof-loop 当前阶段和下一步建议。
- proof/impact 阶段的 Metasploit session、workspace、session action 和目标命令输出证据。
- 影响报告可信度的事实，例如服务版本、CVE、PoC 结果、before/after 状态。

低优先级内容包括重复 banner、泛化工具说明、已过期 deferral、与当前 focus 无关的枚举噪音和完整长 stdout。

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

一次完整 run 的成本不只取决于“总上下文窗口有多大”，还取决于每轮请求是否天然适合 prefix cache。DeepSeek 的 prefix cache 通常要求前置 token 完全一致；如果每轮把 run id、step、remaining budget、最新 observation、evidence 路径、checkpoint、动态工具状态都重渲染到靠前位置，即使语义类似，也会造成大量 `prompt_cache_miss_tokens`。本系统的做法是让请求形态接近“上一轮完整请求 + 最新交换追加在末尾”，也就是 append-only transcript：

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

缓存设计有两个容易混淆的点：

- cache hit ratio 高不等于总 token 低；如果 append-only 后缀无限增长，旧前缀可以命中缓存，但新增后缀仍会持续烧 token。
- 简单缩小 context budget 不等于更聪明；过度裁剪会让模型丢失 proof-loop、operator decision 或 evidence judgement。

因此系统同时做两件事：

- 让稳定内容尽量稳定：system prompt、cacheable prefix、bootstrap tools schema、tool usage digest。
- 让动态内容尽量短而可回读：ObservationPacket、artifact paths、prompt-safe parsed findings、Result Analyst 摘要、checkpoint/event delta。

当 `prompt_profile_v2_append_only` 显示 `append_only_history_large`、`latest_delta_large`、`tool_schema_large`、`compaction_threshold_exceeded` 时，排查顺序应是：先看 raw output 是否误进 prompt，再看 tool_detail/resource_read 是否过大，再看重复 deferral 和失败摘要是否去重，最后才调整上下文预算。

主控路径和预算保护属于能力效率层。它不改变 prefix cache 机制，而是减少模型在已经有 L3 候选时继续泛化枚举、提前报告或重复试错的回合，把剩余预算导向 channel proof、session list、payload/listener repair、Command Primitive、L4 command output 和 L5 before/after。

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

这两个 store 是自研 harness 的持久化底座。没有它们，Agent 会退化成一次性聊天：工具输出只能靠 prompt 暂存，checkpoint 无法恢复，报告无法追溯，Result Analyst 也无法在上下文瘦身后回读原文。分层后的原则是：

- EvidenceStore 回答“外部世界发生了什么”：工具原始输出、stderr/stdout、policy decision、timeline、artifact manifest。
- SessionStore 回答“Agent 当时怎么想、走到哪里”：LLM transcript、runtime context、RunState snapshot、checkpoint、recap、Metasploit state、operator decision。
- 报告层从二者取证：既不能只看模型总结，也不能把 raw log 当最终结论。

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

checkpoint 不是简单保存最后一步，而是保存可分叉的决策边界。尤其是以下节点不能被覆盖：

- L3 attack surface selection 前。
- post-primitive control strategy selection 前。
- L4 command selection 前。
- L5 impact goal selection 前。
- 关键 proof-loop 阶段变化前后。

如果从最新 checkpoint resume，可以接着原 run 继续；如果从非最新 checkpoint resume，应形成新 run 分支，避免覆盖原分支的证据和报告。这样同一个 L3 候选点可以分别测试 ActiveMQ、Log4j，或者同一个 Command Primitive 可以分别测试 L4 session 和 L5 impact。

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

静态 parser 不再承担所有语义判断。当前实现增加第二层 LLM 辅助判读，也就是 Result Analyst / Tool Output Analyst。它是系统当前最具体的“子 agent”落地点：主 planner 仍负责攻击链规划和工具选择，Result Analyst 只负责把一次工具执行的原始输出、parser 初判和 artifact 路径转成更可靠的结构化观察，避免主 planner 只看到被静态正则裁剪过的摘要。

- 触发条件：实际执行模式下，目标相关、高价值、存在正向/假设信号，或 parser 初判不确定的输出，例如 Metasploit、nuclei、PoC runner、持久 Kali shell、目标命令输出，以及目标相关扫描/HTTP 指纹输出。
- 输入：受长度限制的 stdout/stderr、request arguments、artifact paths 和已有 parsed findings，不携带完整工具 schema，也不追加到主 planner transcript。
- 输出：`validation_result`、`proof_loop_observation`、`target_command_result`、`tool_exec_failure_feedback`、`metasploit_session`、`llm_tool_output_analysis` 或 `evidence_judgements`。
- L2 输出：当 HTTP/body/banner/service 指纹只支持“疑似漏洞”而不是验证成功时，输出 `vulnerability_hypothesis`，由 Observer 写入 `state.hypotheses`，但不点亮 L3。
- 约束：只能引用工具输出中的证据；不确定时返回 unknown 和推荐下一步，不得臆造漏洞、session、command primitive 或 impact。
- 成本控制：默认 `run.tool_output_analysis_mode=target_facing`，`run.tool_output_analysis_max_chars=6000`；完整原文仍保存在 evidence/session。Analyst 调用不进入主 planner transcript，主 prompt 只接收 ObservationPacket、关键事实和 artifact path。

这层用于解决“真实输出已经包含关键事实，但静态 parser 因格式变体漏识别”的问题，例如 scanner 明确写出 `Log4Shell found via ... (header: User-Agent)` 时，应进入 L3 攻击面而不是停留在 `status=unknown`。

Result Analyst 不是静态 parser 的替代品，而是把工具输出重新交给 LLM 判读的受控通道。parser 负责事实索引和低成本 fallback；Result Analyst 负责语义抽取、失败归因和证据裁判建议；主 planner 负责下一步行动。这样既保留 raw artifact 可回读，又避免把几千行 stdout/stderr 直接塞进主上下文导致 token 爆炸和 cache 失效。

如果分析员或主模型产生带 CVE 的高置信 hypothesis，`AttackWorkOrder` 会创建 `hypothesis_validation` 工作单，提供匹配该 CVE 或 service:port 的 scanner、Metasploit check/module run、nuclei、安全 PoC/canary 或等价验证建议。这类工作单是候选选择后的验证/通道确认任务，而不是让低价值服务拖住高置信候选的硬门。这样系统能先把多个高风险候选列给操作者选择，再让 LLM 在所选分支上完成验证和 proof-loop。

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

### 13.4 多角色 / 子 Agent 工作流

NetSec Agent 的“多 agent”不是简单地并发启动多个聊天模型，而是把一次渗透测试拆成多个稳定职责，并让 harness 在正确位置把信息交给对应角色。当前实现采用“单主模型 + Result Analyst 子角色 + 结构化状态机”的形态，后续可以演进为真正的多进程/多模型协作，但设计边界已经按多角色划分：

- Recon Cartographer：确保 L1/L2 覆盖率，不让第一个强信号遮蔽其它开放端口；维护端口发现、服务指纹、HTTP 指纹和 coverage gap。
- Vulnerability Analyst：基于服务、banner、HTTP body、scanner 输出和参考 playbook 生成漏洞假设；没有高置信证据的普通服务应停在 no clear hypothesis，而不是硬耗预算。
- Result Analyst / Tool Output Analyst：读取原始工具输出和 artifact，抽取关键事实、失败分类、候选 CVE、proof-loop 阶段和可修复建议。
- Exploit Engineer：由主 planner 扮演，负责选择模块、写 PoC/helper、准备 listener/payload、修复 quoting/path/dependency/script 错误。
- Proof Engineer：围绕所选攻击面推进 input sink、listener、payload fetch、callback、session、readback、before/after 证据链。
- Evidence Judge：由主 planner 或 Result Analyst 通过 `evidence_judgements` 显式判断 Command Primitive、L4 Control、L5 Impact 是否达标；harness 只做最小一致性校验。
- Operator Liaison：在 L3 攻击面选择、post-primitive 方向选择、L4 命令输入、L5 impact 目标输入等分支点暂停，并把操作者决策作为 LLM 可见事件追加到上下文。

这套角色设计的核心是：代码不应把“看到某个固定字符串”当成最终裁判，也不应把所有原始输出压成不可恢复的一句话。系统要保存 raw artifact，提供 ObservationPacket，维护 attack-chain ledger，要求模型用结构化 `evidence_judgements` 做判断，并在判断后由 Observer/Orchestrator 推进状态、触发分支或生成报告。

`evidence_judgements` 的基本要求是：

- 必须引用当前 run 中的 tool call、artifact、session、callback、readback 或 operator confirmation。
- 必须说明证据来源是目标侧、Kali 本地、第三方回连、Metasploit session、目标可读文件，还是操作者视觉确认。
- 不能把本地脚本打印、payload 编译成功、exploit attempted、JNDI lookup alone、credential valid alone 当成 Command Primitive / L4 / L5。
- 如果证据不足，应返回 unknown / pending，并给出下一步最小验证动作，而不是让路径 exhausted。
- 如果工具输出已经显示 session、目标命令回显、目标源地址 callback、payload fetch、服务停止等事实，模型应主动判定对应层级或说明还差哪类证据。

## 14. Skills 设计

### 14.1 Skill 是什么

Skill 是从成功 run 导出的经验包，包含：

- `skill.json`
- `SKILL.md`
- `run-summary.json`
- 可选 `recap.json`
- 可选 source run 路径

它用于给模型提供历史经验，不是固定 replay。

Skill 是本系统的经验记忆层，不是 exploit shortcut。它解决的是 LLM 在长周期测试中难以稳定复用“上次为什么成功”的问题：例如某类 JNDI 漏洞需要先找真实 logged input sink，某类 MQ RCE 需要观察 XML fetch 和 OOB callback，某类 Metasploit generic payload 没有 session 也可能已经有 blind primitive。Skill 把这些成功经验变成模型可读的策略提示，但不直接执行旧命令。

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

### 14.4 Skill 与 Playbook 的区别

Playbook 是通用漏洞族方法论，Skill 是从本系统真实 run 中沉淀出来的经验包。二者都服务 LLM 推理，但层级不同：

- TTP playbook：描述一类攻击链应该收集什么证据，例如 logged-input lookup RCE、Broker/MQ RCE、Web 管理面、Windows remote access。
- Skill：记录某次成功 run 的关键判断、工具序列、失败修复、证据标准和报告要点。
- Tool adapter：提供真实执行能力。
- Policy / Evidence / Observer：保证 playbook 或 skill 不能绕过当前授权边界。

因此 Log4j / ActiveMQ 的手工成功路径可以作为参考 playbook 或 skill 输入，但不能变成“看到 8080 就硬跑当前靶机 payload”的代码捷径。模型仍需基于本次 run 的真实服务指纹、输入点、listener 输出和 evidence judgement 判断是否可用。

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

因此 evidence layer 采用三层并列判断：Command Primitive 证明“能让目标执行命令”，L4 证明“能拿到反馈型控制”，L5 证明“能造成可观测影响”。Agent 在 `open_mode` 中的目标不是执着拿 session，而是尽可能取得真实测试效果：能拿 L4 就拿 L4；拿不到 L4 但已有 blind primitive，就推进 L5 before/after。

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

Agent 不能让用户把“模式边界”误解成“执行失败”。例如 `manual_review` 达到 L3 后，如果下一步需要 L4 control，系统应明确提示：当前 run 已完成验证模式目标；继续控制目标需要 resume 到 `manual_review` 或 `open_mode`。这个提示应同时出现在：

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
- L5 Impact：影响验证。L5 的目标是可观测影响，包括服务停止/崩溃、DoS、关机、重启、文件/数据影响、格式化/删除类效果或前后状态变化。`manual_review` 下需要人工确认，`open_mode` 下授权 scope 内可直接执行并审计。L5 不要求 L4 必然为 true；如果已经有 Command Primitive，也可以直接尝试影响并用 before/after 证据验证。

L4 证据在实现上分为两类。第一类是强交互通道，例如 Metasploit session、WinRM/SMB/RDP 可执行命令、`target_shell_command` 解析出的远程命令输出。第二类是目标可读 proof file：模型通过 exploit 或远程命令让目标产生文件，再由 Kali 对选中目标地址发起读取，例如 `curl http://target/pwn.txt` 返回 `whoami`、`hostname` 或 marker。这类证据必须能绑定到当前 selected target；单纯本地 shell 打印 `PWNED` 不能点亮 L4。blind RCE 的 OOB callback/listener 单独归入 Command Primitive，并且 source IP 必须与目标匹配。Metasploit `cmd/*/generic` 的 “no session was created” 只能说明反馈型 session 未建立，不等于漏洞不可用：如果 proof 是 OOB callback，则点亮 Command Primitive；如果 proof 是远程输出或目标可读 readback，则点亮 L4；如果随后观察到服务停止或其它 before/after 状态变化，则可以点亮 L5。

不同 risk mode 不应追求同样层级。
### 19.4 通用 Proof-Loop 证据状态机

系统在 L3 到 Command Primitive / L4 / L5 之间加入通用 proof-loop 状态机。它不是漏洞利用自动流程，也不是针对某个当前靶机的快捷路径，而是一个证据裁判和纠偏层：LLM 仍然决定测试哪个攻击面、查哪个模块、写什么脚本、构造什么 payload、用什么监听器、何时转向 session 或 L5；系统只把工具输出中的阶段和失败原因结构化，避免模型把“本地脚本错”“监听端口占用”“输入点没触发 lookup”“目标没取 payload”“目标取了 payload 但命令没回证据”“已经造成 before/after 影响”混成一个模糊的 no-session。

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

这些 finding 进入 Observer、AttackPathRecord、Critic 和 Orchestrator 后，会产生 `primary_proof_loop_required` 或 proof-loop follow-up 反馈：在 L3 已有候选路径且 Command Primitive / L4 未达时，系统会把无关 broad enumeration、凭据漂移或提前报告转成 candidate defer，并交给 Flow Judge 做语义判断；发现覆盖类硬 work order 仍可直接延期。`tool_search/tool_detail/resource_read`、`local_file_write_artifact/read`、`python_probe_runner`、`kali_bash_exec/status/kill`、Metasploit session/workspace、目标命令输出和 materially changed command proof 属于允许继续推进 proof-loop 的高价值动作。这样系统不替 LLM 写 exploit，也不靠静态 service 字符串误拦同一攻击面的替代路径，而是像 coding agent 的测试 harness 一样告诉模型“这次失败是脚本错、监听错、触发错、payload 内容错，还是已经拿到命令 primitive 应该推进 L5”。

### 19.4.1 发现覆盖与失败修复反馈

高阶测试不能因为第一个强信号出现就过早锁死攻击面。`rustscan_fast_ports` 和 `masscan_fast_ports` 是快速端口发现器，不是完整服务枚举结论；它们必须接 `nmap_scan` / `nmap_service_scan` 的 service/version follow-up。若 follow-up 只覆盖快扫已经看到的少量端口，它只能证明这些端口的服务信息，不能证明没有遗漏 `8080`、`8443`、`9000` 等非标准 Web 服务。因此在 L3 分支选择前，Critic 和 Orchestrator 都要求 broad TCP 或等价全端口服务发现，并要求每个 HTTP/HTTPS/非标准 Web host:port 都有 `curl_http_probe`、`whatweb_fingerprint` 或 `httpx_probe` 的显式指纹。缺口会以 `service_discovery_coverage_required` 或 `attack_surface_selection_deferred_for_discovery` 反馈给 LLM，而不是弹出不完整的攻击面菜单。

该规则不是 advisory。Observer 会从当前 `RunState` 派生 `AttackWorkOrder`：选中目标产生 `broad_port_discovery`，开放端口产生 `service_fingerprint`，HTTP/HTTPS/非标准 Web 端口产生 `http_fingerprint`，高价值指纹但缺 reasoning 的服务产生 `hypothesis_synthesis`，明确 CVE hypothesis 产生 `hypothesis_validation`。硬 work order 只覆盖发现层：`broad_port_discovery`、`service_fingerprint`、`http_fingerprint` pending 且尚未选择攻击面 focus 时，Orchestrator 会在工具执行前拦截无关的 validation/RCE/impact/credential/report 请求，返回 `mandatory_work_order_required`。`hypothesis_synthesis` 是 L2 advisory，不硬拦截；`hypothesis_validation` 是候选选择后的验证/通道确认建议，不阻止菜单出现。该反馈不计入 attack path retry，也不会让 exploit/credential path exhausted。这样系统保证发现覆盖，同时避免普通服务标签把高置信漏洞候选拖进预算黑洞。

`attack_chain.service_lifecycle_ledger` 用于向 LLM 展示每个服务当前卡在哪个阶段：`open -> service_fingerprinted -> http_fingerprinted -> hypothesis_generated -> validation_attempted -> L3_validated`。`attack_chain.ttp_playbooks` 则提供通用漏洞族工作流，例如 logged-input lookup RCE、协议/反序列化 RCE、Web 管理面、Broker/MQ、Windows remote access。`attack_chain.agent_role_workflow` 把单模型多角色流程显式化为 Recon Cartographer、Vulnerability Analyst、Exploit Engineer、Proof Engineer、Evidence Judge、Operator Liaison，帮助模型判断下一步应补发现、补假设、修 PoC/proof-loop、判证据来源，还是在正确分支点询问操作者。TTP playbook 和 role workflow 只定义证据序列、职责和失败分类，不包含当前靶机专用 exploit shortcut；模型仍需要基于真实指纹、工具输出、源码/模块和 proof-loop 自己生成验证策略。

工具调用错误也必须是可修复反馈，而不是目标失败。动态 `tool_call` 外层 JSON 解析失败时，系统产生 `tool_call_argument_repair_needed`，携带 parser error 的字符位置、附近片段、常见原因和推荐改写方式。典型原因包括未转义双引号、把多行 Python/PowerShell/shell 直接塞进 JSON 字符串、JSON 被截断、或把真实工具参数放进错误外层包装。推荐动作是写入 run-scoped artifact，再用对应执行工具引用 artifact。

执行层失败会产生 `tool_exec_failure_feedback`，并至少携带 `failure_class`、exit code、cwd、command_preview、stdout/stderr 预览和 artifact 路径。当前失败分类包括 `dependency_missing`、`file_not_found`、`script_traceback`、`shell_syntax_error`、`timeout_interactive`、`path_mismatch`。这些分类属于本地执行面或模型构造问题，不点亮 L3，不扣当前 attack path retry，也不会把路径标记为 exhausted；Observer 只把修复建议加入 `next_actions`，AttackPathRecord 保持 active，LLM 下一轮应修依赖、修脚本、修 quoting、确认 artifact 路径或改用 background job 后重试同一 proof-loop。

### 19.5 Operator Decision 分支选择

当同一目标同时暴露多个可验证攻击面时，系统不应让模型在多个路径之间无约束漂移，也不应要求操作者在测试开始前猜到具体 CVE。高阶模式下可以启用 `--interactive-attack-surface`：Agent 先完成扫描、假设和 L3 验证，随后如果 `attack_surface_queue` 中有多个候选，运行时会产生一个明确的人工分支节点。

该分支节点有三层语义：

- `attack_surface_selection_branch` checkpoint：选择前的可恢复点。以后可以 resume 回来选择另一条攻击面。
- `attack_surface_selection_required` 事件：CLI/start 展示候选列表，操作者按编号、service、CVE、title 或 id 选择。
- `operator_attack_surface_selected` event delta：操作者选择被追加到 LLM conversation 尾部，模型下一轮能显式看到“接下来聚焦这个服务/CVE/path”。

选择后，`attack_surface_focus` 会进入 context 和报告。它只约束控制/RCE/影响类动作的方向；工具搜索、schema/detail/source、资源读取、session/workspace 状态查询、bash job 状态读取仍然允许。若静态检查怀疑某个控制类工具偏离所选攻击面，系统只生成 candidate defer，并把 focus、工具参数、近期证据和候选原因交给 Flow Judge；Flow Judge 语义判断为 off-focus、重复无进展或跳过必要分支时才返回 `attack_surface_focus_deferred` / `flow_judge_deferred`，否则工具继续执行。非交互场景可以用 `--attack-surface-focus` 在候选出现时自动匹配，但这是自动化/回放能力，不是主交互设计。

攻击面选择不是唯一的人工分支。系统还支持两个后续 operator decision：

- `control_strategy_selection_branch` checkpoint：已有 Command Primitive 或反馈型 L4 后的可恢复点。操作者可以选择 `feedback_session_first`、`command_primitive_then_impact` 或 `parallel_minimal_proof`。选择结果以 `operator_control_strategy_selected` 追加给 LLM，告诉模型接下来是只走反馈型 L4、直接接受已证明 primitive 推进 L5，还是先完成 L4 再推进 L5。
- `l4_command_selection_branch` checkpoint：操作者选择 `feedback_session_first`，或选择 `parallel_minimal_proof` 且反馈型 L4 已建立后的可恢复点。操作者输入目标侧命令，例如 `whoami`、`hostname`、`ipconfig` 或其它授权命令。选择结果以 `operator_l4_command_selected` 追加给 LLM，告诉模型通过当前 L4/session/control channel 执行原始命令并返回靶机侧输出；该分支不是 L5 impact。
- `impact_goal_selection_branch` checkpoint：已有 Command Primitive 且操作者已在 post-primitive direction 中选择/允许推进 L5 时的可恢复点。若操作者选择 `feedback_session_first`，该分支不会提前出现；若选择 `parallel_minimal_proof` 且 L4 已建立，则 L4 命令分支完成后才出现。操作者可以选择 `stop_selected_service`、`write_marker_file`、`restart_or_reboot`、`crash_or_dos`，也可以输入自由文本目标，例如 `custom: open calc.exe on target desktop` 或中文描述。选择结果以 `operator_impact_goal_selected` 追加给 LLM，告诉模型本次影响验证要围绕哪个目标收集 before/after、机器日志或 operator visual confirmation 证据。

这些选择都不是 hidden state。`RunState`、`runtime_delta`、`attack_path_manager`、report 和 transcript 都会携带瘦身后的 operator decision。LLM 在下一轮会直接看到“操作者选择了什么、为什么、如何继续”，而不是只看到一个内部布尔标记。CLI/start、配置文件和 Workbench 都应能表达这三类选择；非交互字段用于自动化/回放，交互字段用于在运行时暂停、显示候选、等待操作者确认。

## 20. 安全设计

安全设计是 harness 的强制执行层，不依赖模型自觉，但也不能把模型的合法测试能力锁死。它的目标不是用脆弱 allowlist 替代 LLM 判断，而是在授权实验室内把“能做什么、对谁做、在哪个风险模式做、是否需要操作者确认、如何审计”变成代码可验证的边界。

### 20.1 安全边界原则

系统只在用户自有、授权、隔离的 VM lab 中工作。PolicyEngine / ScopeGuard / Executor 的职责是：

- 验证目标是否落在 `authorized_scope`、已选 target 或运行时 target selection 范围内。
- 区分攻击目标参数和 Kali 基础设施参数：`target`、`rhost`、`url` 等按工具 schema 检查；`lhost`、`srvhost`、`callback_url`、listener URL、payload hosting URL 等属于攻击机基础设施，不应被误判为越界目标。
- 根据 mode 判断动作语义：普通扫描、漏洞验证、RCE/channel confirmation、L4 session/remote output、L5 impact 属于不同风险层。
- 在 `manual_review`、`manual_review`、`manual_review`、`open_mode` 中提供不同 gate 策略，防止低风险模式静默执行高风险动作。
- 对 denylist 行为保持硬阻断，例如未授权公网目标、越界扫描、持久化、传播、隐蔽、逃避检测、凭据外泄、破坏性删除/格式化等。
- 对所有实际执行动作写入 evidence、session transcript、checkpoint 和 report，保证可复盘。

这里的安全边界不是“默认禁止模型使用 shell 或组合命令”。`local_shell_command` 可以安装依赖、运行 helper script、发起 Kali 到目标的组合命令；`target_shell_command` 可以承载 Python、管道、远程命令执行和 L5 影响验证。二者都必须走 MCP 注册工具、PolicyEngine、EvidenceStore、SessionStore、parser/Result Analyst 和报告层；区别只是命令的风险语义、目标绑定和证据要求不同。

### 20.2 风险模式

- `safe_mode`：允许发现、服务枚举、非侵入指纹和报告，不应推进漏洞利用。
- `manual_review`：允许验证漏洞假设和 L3 attack surface，但不应执行 RCE、session、影响动作。若需要继续，报告和 CLI 应提示 resume 到更高模式。
- `manual_review`：允许在授权目标上做通道确认、Command Primitive、L4 session/remote output，但不默认执行破坏性影响。
- `manual_review`：允许经人工确认后的 DoS、崩溃、重启、关停等影响验证。
- `open_mode`：在授权 scope 内允许完整 L3 -> channel proof -> L4/L5 测试，但仍阻断 denylist 和越界目标，并保留审计。

风险模式不应成为“误拦正常测试”的理由。比如已选择 Log4j/8080 后，Metasploit HTTP 模块、marshalsec LDAPRefServer、HTTP class server、curl header trigger 都属于同一攻击面的合理通道确认动作；系统应把所选攻击面清晰反馈给模型，而不是用过窄 service 字符串匹配把同 focus 的 HTTP exploit 误判为漂移。

### 20.3 Policy 与 LLM 自主性的关系

Policy 层只裁剪边界，不替模型做攻击链决策：

- 不用静态 parser 或硬编码 CVE 规则直接决定漏洞是否成立。
- 不因命令参数不在小 allowlist 中就阻断 LLM 合理测试；未知参数应结合 scope、mode、denylist 和工具语义判断。
- 不把工具执行错误、JSON quoting 错误、依赖缺失、路径不一致当成漏洞失败。
- 不把本地输出当目标证据，也不把 credential-only、exploit attempted、JNDI lookup alone 当成控制权。
- 当 action 被阻断或延期时，必须给模型返回可修复原因、相关 evidence/artifact 路径和推荐重写方式。

换句话说，harness 的安全设计要让模型“能做实验、能犯可修复错误、能继续推进”，但不能让模型越过授权边界或把无效证据写成成功。

### 20.4 审计与脱敏

所有关键对象都必须可追踪：

- tool call 参数、mode、policy decision、risk classification、cwd、command preview。
- raw stdout/stderr artifact、parser findings、Result Analyst findings、ObservationPacket。
- human gate、operator decision、branch checkpoint、resume/fork 关系。
- Metasploit workspace/session、Kali background job、listener/payload/helper artifact。
- secret redaction、Metasploit output redaction、report 中的证据引用。

审计的目的不是让报告堆日志，而是让后续 replay、resume、LLM 复盘、人工核查和回归测试都能找到“为什么系统当时认为到了 L3 / Command Primitive / L4 / L5”。

## 21. 测试策略

测试策略不是只看 pytest 数量，而是验证自研 harness 的架构不变量是否成立。NetSec Agent 的风险主要不在单个函数是否返回正确字符串，而在多轮 LLM、工具执行、证据裁判、operator decision、checkpoint 和报告之间是否保持同一套语义。因此测试要覆盖三层：

- 单元测试：验证单个模块的确定性行为，例如 config、scope、risk、parser、work order、context slimming、evidence/session 写入。
- 组件测试：验证模块之间的数据流，例如 MCP descriptor 到 function schema、tool_call 到真实工具执行、parser/Result Analyst 到 Observer、checkpoint 到 resume。
- 实验回放测试：用真实 run artifact 或 Kali fixture 验证一条攻击链是否按预期从 L1/L2/L3 推进到 Command Primitive / L4 / L5。

### 21.1 单元测试边界

单元测试应覆盖以下不变量：

- `RunIntent`、`RunConfig`、CLI/start/workbench 参数最终进入同一个 orchestrator 路径。
- ScopeGuard 区分授权目标和 Kali 基础设施参数，不把 `lhost/srvhost/callback_url` 误判为越界目标。
- PolicyEngine 按 mode、risk、scope、denylist 和 human gate 判断动作，而不是靠狭窄参数 allowlist 阻断合理测试。
- ToolSpec 能稳定转成 MCP descriptor 和 function schema；bootstrap tools 不随每轮动态状态变化。
- Parser 只做事实抽取，不直接替代 `evidence_judgements` 成为最终成功裁判。
- Result Analyst 输出能进入 Observer，但无法绕过证据引用和目标一致性校验。
- EvidenceStore 对每次工具调用写唯一 raw artifact，不覆盖同名 stdout/stderr。
- SessionStore 能保存 transcript、context、snapshot、checkpoint、Metasploit state 和 operator decision。
- AttackWorkOrder 能生成发现覆盖任务，但不把无高置信假设的普通服务硬推到 L3。
- Report writer 能区分 L3、Command Primitive、L4、L5 和普通弱风险发现。

### 21.2 集成测试边界

集成测试应验证完整数据流，而不是只验证单个工具能否启动：

```text
LLM tool_call
  -> MCP tools/call
  -> PolicyEngine / ScopeGuard
  -> ToolExecutor
  -> EvidenceStore raw artifact
  -> parser facts
  -> Result Analyst judgement
  -> Observer / RunState
  -> ObservationPacket
  -> next LLM turn
```

关键集成场景包括：

- 端口发现后，每个开放服务至少进入 service fingerprint / L2 judgement。
- HTTP-like 端口必须有 HTTP 指纹 work order；批量工具漏掉某端口时生成 fallback，而不是无限 pending。
- 高置信 L3 候选出现后，即使只有一个候选，也进入 operator attack surface selection。
- 选择攻击面后，控制/影响测试围绕所选 focus，但不会因过窄 service 字符串误拦同一攻击面的合理模块。
- 通道确认阶段先判断 Command Primitive / L4 是否成立，再触发 post-primitive direction 交互。
- 选择 L4 后，系统要求目标侧命令输出；选择 L5 后，系统要求自定义影响目标和 before/after 证据。
- 从非最新 branch checkpoint resume 时创建新 run 分支，不覆盖原分支证据。

### 21.3 回归测试边界

每个真实 bug 都应沉淀为三件事：

- 最小 fixture 或 run artifact：保留触发问题的输入、输出、session 状态或 checkpoint。
- 针对性测试：明确断言系统应该如何分类、反馈、推进或阻断。
- 文档同步：如果 bug 暴露的是设计语义不清，应同步更新本白皮书和实现总览。

典型回归类型包括：

- parser 漏识别关键工具输出，但 raw artifact 中已有事实。
- Result Analyst 发现证据后，Observer 没有进入 L3 或 Command Primitive。
- local helper 脚本错误被误判为目标不可利用。
- tool_call JSON quoting 错误消耗 attack path retry。
- L3 候选菜单混入普通端口、工具路径或 attempted 结果。
- prompt 历史误带 raw stdout/stderr，导致缓存命中正常但总 token 失控。
- report 把普通弱风险、L3、Command Primitive、L4、L5 混为同一类发现。

## 22. 当前成熟度评估

当前系统的设计成熟度已经覆盖一个完整 LLM-first penetration-testing harness 的核心闭环：工具服务、策略边界、证据存储、上下文控制、攻击链状态、operator decision、proof-loop 和报告。剩余工作不应被理解为“缺少某个框架能力”，而是工程验证、真实工具输出覆盖和长 run 稳定性的持续收敛。

### 22.1 已成型能力

- 自研 agent loop：Planner、Executor、Observer、Critic、Result Analyst、Flow Judge、Operator Liaison 已形成明确职责。
- MCP/function calling 桥接：模型接口、工具服务、真实执行、审计状态已经分层。
- Attack-chain ledger：服务发现、指纹、L2 judgement、L3 候选、通道确认、L4/L5 分层具备统一语义。
- Evidence-first persistence：raw artifact、timeline、session、checkpoint、snapshot、report 分工明确。
- LLM evidence judge：成功层级由模型基于证据显式判断，harness 做最小一致性校验。
- Operator branch：关键选择点可暂停、可恢复、可分叉，并作为 LLM 可见事件追加。
- Token/cache harness：稳定前缀、bootstrap tool schema、append-only delta、raw evidence 外置和 prompt profile 已形成成本控制框架。
- Skills/playbook 记忆：成功路径可以沉淀为经验提示，但不能绕过当前 run 的证据和 policy。

### 22.2 仍需工程验证的边界

- 真实 Kali 长 run：需要继续用多服务靶机验证模型是否稳定完成 L1/L2/L3、通道确认、L4/L5 分支和最终报告。
- 工具输出多样性：nmap、httpx、whatweb、Metasploit、nuclei、临时 PoC 和 shell 输出仍需要更多真实 fixture。
- Result Analyst 成本与收益：需要在真实 token usage 中验证“子 agent 判读 + raw artifact 外置”是否稳定降低主模型误判和总成本。
- ControlChannel 抽象：Metasploit session、WinRM/SMB/RDP 命令、目标可读 proof、blind primitive 仍可进一步抽象成统一控制/影响通道。
- Workbench 成熟度：UI 层需要更完整地呈现 branch checkpoint、gate、proof-loop、evidence judgement 和 report。
- 多模型/多角色拆分：当前是单主模型 + Result Analyst 子角色；未来可把 Recon、Vuln Analyst、Proof Engineer、Evidence Judge 拆成独立模型调用。

### 22.3 不应回退的设计边界

- 不回退到“端口号或 banner 触发硬编码 CVE/exploit”的扫描器式逻辑。
- 不把静态 parser 重新变成 Command Primitive / L4 / L5 的最终裁判。
- 不为了安全而用狭窄 allowlist 阻断 LLM 合理测试；应通过 scope、mode、gate、denylist、evidence 和审计控制风险。
- 不把 Log4j/ActiveMQ 手工路径写成当前靶机专用捷径；它们只能作为 playbook/skill/fixture。
- 不把 compaction 当成普通每轮摘要；compaction 是阶段边界或高水位下的 cache reset。
- 不把 report.md 当唯一输出；最终还需要面向目标对象的 findings report，体现风险、CVE、PoC、影响和修复建议。

## 23. 修复原则

修复系统问题时，应优先维护 harness 架构不变量，而不是用临时特例掩盖问题。判断一个修复是否正确，核心看它是否让 LLM 更清楚目标、证据、状态和下一步，而不是让代码替 LLM 做更多漏洞判断。

### 23.1 优先修数据流

如果模型“没看出来”或“没继续做”，先检查：

- 工具输出是否完整写入 raw artifact。
- ObservationPacket 是否给出了关键事实和 artifact path。
- Result Analyst 是否触发，是否把关键事实反馈给主 planner。
- RunState / AttackWorkOrder 是否表达了当前服务卡在哪个 lifecycle。
- Context 是否把 operator decision、selected focus、proof-loop 状态和失败分类传给模型。
- 工具错误是否被分类为可修复，而不是目标失败。

### 23.2 避免错误修复方向

以下修法会破坏系统设计：

- 为某个靶机端口写死 CVE 识别。
- 为某个工具输出写死“看到字符串就 L4/L5 true”，不经过证据裁判。
- 因为模型走错路就过度收紧工具参数，导致下一类漏洞也无法测试。
- 为降低 token 直接删掉 operator decision、proof-loop 状态或 raw artifact path。
- 为解决单次菜单问题放弃 branch checkpoint。
- 为绕过 parser 缺陷把所有 stdout/stderr 原文塞回主 prompt。

正确修法应是增强反馈、证据、状态和 prompt 契约。例如 parser 漏识别应补 fixture 和 Result Analyst；模型误判应补 evidence judgement schema 和最小校验；工具参数错误应补 repair feedback；阶段卡死应补 work order 或 proof-loop 状态，而不是写死 exploit 流程。

### 23.3 文档同步

本白皮书是系统设计基线。代码、配置、测试和用户手册出现语义变化时，应同步检查：

- `项目需求与设计文档.md`
- `docs/LLM-first Agent架构与重构计划.md`
- `docs/Agent实现总览与同步说明.md`
- `docs/Agent工具面与动态编排设计.md`
- `docs/Agent CLI与用户交互设计.md`
- `configs/runtime.defaults.yaml`
- `configs/tool-registry.yaml`

同步目标不是复制实现细节，而是保证核心语义一致：LLM-first、evidence-first、attack-chain ledger、operator branch、policy boundary、prompt/cache discipline。

## 24. 演进路线

演进路线围绕三个方向：提高模型判断质量、提高工具执行覆盖、提高长 run 的稳定性和可复盘性。

### 24.1 能力演进

- Result Analyst 从单次工具输出判读，扩展为可复盘的 evidence review agent。
- AttackWorkOrder 从发现覆盖扩展为更完整的 TTP workflow queue。
- ControlChannel 抽象统一 Metasploit session、远程命令输出、目标可读 proof 和 blind command primitive。
- Findings report 从 run 总结扩展为正式渗透测试报告视角，包含风险评级、PoC、影响、证据和修复建议。
- Skills 从手工导出扩展为成功 run 自动沉淀、检索和质量评分。

### 24.2 工程演进

- 增加真实 Kali fixture 和 replay 测试，覆盖更多工具输出格式。
- 强化 Workbench 对 checkpoint、branch、gate、proof-loop、evidence judgement 的可视化。
- 接入 provider tokenizer，减少估算误差。
- 优化 prompt profile，使 token 成本、cache 命中、动态后缀增长和 compaction 原因更透明。
- 完善 stdio / remote_http MCP service 的认证、边界和部署形态。

### 24.3 研究演进

- 比较 DeepSeek、本地模型和其它 provider 在同一 harness 下的工具调用质量、证据判断质量和 token 成本。
- 将普通 IP 网络 Agent 与 CoLoR 场景对照，分析 discovery stopping、evidence acquisition、attack-chain completion 的差异。
- 探索单主模型多角色、Result Analyst 子模型、多 agent 分工三种形态的成本和效果。
- 将 ATT&CK / CAPEC / CVE / CWE 映射引入 findings report 和 playbook 检索，但保持最终判断仍基于本次 evidence。

## 25. 设计基准一句话

NetSec Agent 的目标不是“自动运行一串渗透命令”，而是“为大模型提供一个安全、可审计、可恢复、可扩展的 Kali 工具操作环境，使模型能在授权实验室内基于真实反馈自主完成攻击链推进”。
