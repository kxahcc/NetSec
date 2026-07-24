# ADR-0006：Tool Runtime 与 MCP 边界

状态：Accepted  
日期：2026-07-23

## 背景

V1 Host Agent 曾把很多本地 Kali 工具能力放进“内部 MCP 工具服务”的心智模型。这个设计能支撑早期原型，但和成熟 Agent 产品的主流形态不完全一致：成熟系统通常把 shell、文件、搜索、浏览器、扫描器和本地执行器作为平台内置 function tools / native adapters；MCP 更适合作为客户端连接外部 MCP Server 的扩展机制。

V2 是成熟化重构，不长期保留“本地 Kali 工具都 MCP 化”的默认设计。`present` legacy 保持冻结；正常 Host Pentest 与 Web Asset Agent 路径统一到新的 Tool Runtime。

## 决策

- V2 默认工具体系为 `native Tool Runtime`：
  - bootstrap function tools：`tool_search`、`tool_detail`、`resource_read`、`prompt_get`、`tool_call`；
  - native Kali adapters：Nmap、Nuclei、httpx、Katana、Metasploit、kali_bash、local_file、target_shell 等；
  - 统一经过 ToolRegistry、PolicyEngine、ScopeGuard、Parser、EvidenceStore 和 SessionStore。
- Tool Runtime 采用“能力完整暴露 + 动态风险治理”：
  - 工具 schema 不使用 `forbidden_args` 这类适配层禁用列表；
  - credential、PoC、exploit、命令、写入等能力应作为可见参数、扩展 `extra_args` 或更专用工具暴露给 LLM；
  - PolicyEngine 只根据 scope、risk intent、permission mode、Human Gate 和审计要求决定 allow、confirm、defer 或 mode escalation；
  - Evidence Judge 继续独立判断证据等级，工具尝试、banner、候选信号不能直接升级为成功利用。
- MCP 作为 `external MCP client connector`：
  - 用户可在配置/Web 中声明外部 MCP Server；
  - 外部 server 的工具 schema 必须经过角色、阶段、风险、可见性和审核过滤；
  - 未审核外部 MCP 工具不直接进入模型可见目录。
- Host Pentest Agent 正常路径一起迁移：
  - 默认 `tool_schema_mode=native_dynamic`；
  - 默认 `tool_client_mode=native`；
  - 旧 `mcp_client_mode` 只作为旧配置读取别名，不作为 V2 架构目标。

## 影响

- Agent prompt、runtime context、checkpoint、tool catalog 和 Web inspect 统一显示 Tool Runtime 语义。
- V1 registry 工具在 V2 中被视为 `native_adapter / in_process / host_runtime`，不是长期 legacy MCP 兼容层。
- 外部 MCP connector 会在 catalog 中独立显示 server 状态、transport、角色/阶段限制和风险提示。
- Host run 会持久化 Tool Runtime manifest，用于恢复、报告、LLM 调试和 Kali 环境修复。
- 后续 Web UI 需要提供 MCP connector 配置、连接测试、tool schema 导入/审核、启停和审计视图。

## 非目标

- 不把所有 Kali 工具改造成 MCP server。
- 不让未知外部 MCP server 一接入就把工具裸露给 LLM。
- 不改变 `present` legacy 的冻结输出语义。
