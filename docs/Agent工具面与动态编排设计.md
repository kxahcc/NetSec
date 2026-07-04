# Agent工具面与动态编排设计

版本：v0.6  
日期：2026-06-26  
状态：能力级 Kali tool service、通用模板执行、运行时工具注册和主 loop MCP 工具协议层已落地，后续继续按真实 Kali 输出补 parser/fixture

## 1. 设计目标

工具层不是固定脚本流水线，也不是裸放整个 shell，而是给 LLM 一个受控、可组合、可审计的 Kali 能力服务。LLM 负责选择工具、参数、重试和阶段推进；代码负责 schema、scope、policy、执行、解析、证据、session 和门控。

## 2. 当前实现形态

工具清单由 `configs/tools.example.yaml` 描述，`ToolRegistry` 是底层能力清单。主 Agent loop 不再直接从 registry 调 executor，而是通过 `InProcessMCPToolClient` 获取 MCP tool descriptors，再转换成 DeepSeek function schema。所有主流程工具调用都进入：

`LLM -> MCP tools/list schema -> MCP tools/call -> ToolRegistry -> PolicyEngine -> ToolExecutor -> Parser -> Observer/Session/Evidence`

因此 MCP 是主工具协议层，但不替代 adapter/schema/policy；它统一暴露和调用 Kali 能力，安全边界仍由 policy/executor/parser 承担。

当前 executor 支持两类工具：

- 专用 adapter：例如 `nmap_scan`、`httpx_probe`、Metasploit 混合能力、local file/shell。
- 通用 `command_template` adapter：注册表中声明 `policy.command_template` 的工具可由通用层构造 argv，并统一处理 defaults、optional_args、路径 allowlist、secret redaction 和 dry-run/execute。

## 3. 能力级工具面

### 3.1 Nmap 与目标发现

保留旧 preset：

- `nmap_host_discovery`
- `nmap_service_scan`

新增能力级入口：

- `nmap_scan`：支持 `host_discovery`、`top_ports`、`full_tcp`、`udp_light`、`service_version`、`safe_scripts`、`targeted_scripts`。
- `nmap_ping_sweep`：授权网段/主机发现。
- `arp_scan_discovery`、`fping_sweep`：本地实验网段发现辅助。

`nmap_scan` 让模型选择扫描策略，不再只能点两个固定按钮。`targeted_scripts`、`udp_light` 会被 policy 动态提升为需要更强模式或 gate 的行为。

### 3.2 本地 Kali 工具

新增受控本地能力：

- `local_shell_command`
- `local_file_read`
- `local_file_list`
- `local_file_write_artifact`

这些工具用于 Kali 本机环境检查、artifact 读取、依赖安装、辅助脚本、pipeline 和从 Kali 发起的目标相关命令。它们不是绕过 Agent 的裸 shell，也不能绕过 scope/mode/gate：`local_shell_command` 仍通过 MCP `tools/call`、PolicyEngine、EvidenceStore 和 SessionStore；如果命令语义包含远程控制、服务停止、重启、删除、格式化、Crash / DoS 等 L4/L5 行为，会被动态提升到对应模式和人工确认语义。文件工具只允许项目/证据目录内路径，`local_file_write_artifact` 可写 helper artifact 或材料，但写文件本身不构成 L4/L5 证据。模型传入 `artifacts/foo.py`、`artifacts/foo.xml` 或项目 `artifacts/` 下的绝对路径时，执行层会归一化到当前 run 的 `artifacts/runs/<run_id>/artifacts/` 沙箱，避免 helper 脚本污染父级 `artifacts/` 目录或被后续 run 误复用。

### 3.3 Metasploit 混合模式

保留基础工具：

- `metasploit_module_search`
- `metasploit_module_info`
- `metasploit_check`
- `metasploit_exploit`

新增能力级 adapter：

- `metasploit_workspace_state`
- `metasploit_module_options`
- `metasploit_module_run`
- `metasploit_console_rpc`
- `metasploit_session_list`
- `metasploit_session_action`

这些不是把每条 Metasploit 命令拆成小工具，而是给 LLM 几个可组合能力。`metasploit_module_run` 可用于 check/auxiliary 类操作；如果对 exploit 模块执行 `run`，policy 会要求 `rce_confirm`。`metasploit_session_action` 是 critical，必须专门模式和人工 gate。

### 3.4 通用模板工具

新增注册并可执行：

- `feroxbuster_content_discovery`
- `xfreerdp_connect_check`
- `evil_winrm_connect_check`
- `msfrpcd_status_check`
- `sqlmap_safe_probe`
- `wpscan_fingerprint`
- `hydra_configured_credential_check`
- `john_offline_audit`
- `hashcat_offline_audit`

这些工具先以通用模板执行，风险由 `min_mode/direct_execution_from_mode/requires_human_gate/requires_policy_decision` 控制。凭据类字段通过 `secret_fields` 脱敏；`wordlist/hash_file` 等通过 `path_allowlist_fields` 限制在项目、artifact 或已批准 Kali wordlist 路径内。

### 3.5 工具库存与运行时注册

新增模型可见内部工具：

- `tool_inventory_query`：查询已知工具、安装状态、注册状态和可启用模板。
- `tool_registration_propose`：为某个二进制生成注册提案；未知工具只返回需要开发者审核，不可执行。
- `tool_registration_enable`：只启用已审核模板，把新工具加入 runtime registry，并进入 checkpoint/session snapshot。

这相当于 skills 式的“能力加载”，但不会暴露裸 `/usr/bin/*`。模型如果发现某个 Kali 工具有用，应先查询库存；有模板才启用；无模板则提出 adapter 需求。

## 4. 动态编排原则

- LLM 选择工具和参数，代码不固定攻击链顺序。
- 工具结果以 raw artifact 落盘，以 parser 摘要回到上下文。
- `blocked_by_mode` 工具不得在当前模式反复请求。
- 未注册工具不允许直接 target-testing。模型应先用 `tool_inventory_query` 查看库存，有已审核模板则 `tool_registration_enable`，无模板则 `tool_registration_propose` 等待开发者补 adapter。
- 漏洞假设由 LLM 根据证据生成，代码不做漏洞硬编码匹配。

## 5. Parser 与状态

当前 parser 覆盖 nmap XML/text、host discovery、rustscan、masscan、curl、whatweb、pd-httpx、SMB/Windows 枚举、nuclei、Metasploit search/info/check/session/workspace、local file/shell、skill 工具、tool registry 工具和 generic probe。

Parser 仍是手写确定性提取器，优点是可审计、无额外 Kali 依赖；缺点是需要继续用真实 Kali 输出补 fixture。后续优先补：Metasploit workspace/options、arp-scan/fping、nuclei 不同模板输出、netexec/enum4linux 权限失败格式。

### 5.1 Result Analyst 与 ObservationPacket

v0.68 起，parser 不再承担最终证据判断。工具输出链路固定为：

```text
Executor -> unique raw artifact + artifact-index.jsonl
         -> parser low-cost index
         -> Result Analyst structured judgement
         -> ObservationPacket
         -> main planner prompt
```

Result Analyst 对目标相关扫描、HTTP 指纹、验证、PoC、shell/proof 输出做二次分析；被动指纹通常产生 L2 service judgement 或 vulnerability hypothesis，只有具备明确产品/版本/应用 marker 的高置信证据时，才可形成 validation-ready/L3 候选供操作者选择。v0.78 起，Command Primitive、L4、L5 的正式推进改为 LLM evidence judge：主 planner 可在控制 JSON 中返回 `evidence_judgements`，Result Analyst 也可在工具输出判读后返回同一结构；Observer 只做目标匹配、证据引用、JNDI lookup alone、本地伪证据等最小校验，然后按模型判定推进状态和 operator branch。也就是说，parser 是证据提取器和兜底，不再是某几个工具模式的最终成功裁判。ObservationPacket 必须带 raw artifact 路径和 readback hint；如果批量 HTTP 探测请求了某个 host:port 但输出缺失，packet 要生成 coverage gap 与精确 fallback tool call。

## 6. 当前测试

主机侧回归：

```bash
python -m pytest tests/unit -q
```

当前结果：`118 passed`。

新增覆盖：能力级 schema、`nmap_scan` profile、受控 local shell/file、CIDR scope、Metasploit 泛化运行边界、host discovery parser、通用 command_template、工具库存/注册、运行时 registry checkpoint、MCP registry/resource/prompt 复用、主 loop 通过 `mcp_tools_list` / `mcp_tools_call` 事件执行工具。

## 7. 后续开发重点

- 用 Kali 真实输出继续补 parser fixture。
- 将外部 MCP stdio 服务继续推向更完整的 skills/search/load 和运行管理服务，保持与主 loop 的 in-process MCP client 共用同一后端。
- 增强 Metasploit RPC 的 workspace/options/session 结构化读取。
- 根据真实测试反馈微调 local shell allowlist，避免过紧或过松。
- 将成功 run 自动沉淀为 skill，并让 LLM 显式 search/load 后复用。
