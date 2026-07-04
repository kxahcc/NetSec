# Agent接口形态设计

版本：v0.5  
日期：2026-06-26  
状态：当前实现说明 + 后续接口演进计划

## 1. 设计结论

本项目当前主流程采用 **DeepSeek function calling + 内部 MCP tool client**。function calling 仍是 DeepSeek 侧的工具调用外壳，但模型可见工具来自 MCP `tools/list`，实际工具调用进入 MCP `tools/call`。MCP 不再只是旁路查询层，而是主 Agent loop 的工具协议层。

当前真实链路是:

```text
CLI -> RunOrchestrator -> InProcessMCPToolClient
   -> MCP tools/list -> DeepSeekProvider / OllamaProvider
   -> tool_calls / control JSON
   -> MCP tools/call
   -> ToolRegistry -> PolicyEngine -> ToolExecutor -> Parser -> Observer
   -> Memory / Evidence / Session / Report
```

Planner、Critic、Executor、Observer 是逻辑角色。当前实现不是多进程多模型拆分，而是单一 LLM + Python harness；主 loop 使用 in-process MCP client，外部 MCP server 可供其它客户端以 tools/resources/prompts 方式调用同一套能力。

## 2. 当前实现

### 2.1 模型接入

当前有两个 provider:

- `agent/llm/deepseek.py`: 直接请求 DeepSeek 官方 API;
- `agent/llm/ollama.py`: 面向本地 Ollama 兼容接口;
- `agent/llm/factory.py`: 依据 `LLMConfig.provider` 选择 provider。

CLI 现在还能覆盖:

- provider;
- model;
- base URL;
- API path;
- auth env。

### 2.2 工具暴露

`agent/core/tool_registry.py` 从 YAML 工具清单读取 `ToolSpec`。MCP service 先把 ToolSpec 导出为 MCP tool descriptor，再由 internal MCP client 转换成 DeepSeek function schema。

每个工具会携带:

- `id`
- `binary`
- `category`
- `phases`
- `risk_level`
- `timeout_seconds`
- `input_schema`
- `min_mode` / `direct_execution_from_mode`
- `requires_human_gate`
- `policy`
- `retry_strategies`
- `notes`

工具暴露现在有三种层次：

- 主 Agent loop：`RunOrchestrator -> InProcessMCPToolClient -> MCP tools/list/tools/call`。
- DeepSeek function calling：只作为模型侧工具调用格式，由 MCP tool descriptor 转换得到。
- MCP stdio server：外部服务化使用，复用同一 registry/policy/executor。
- CLI `list-tools` / `run-tool` / `tools inventory`：人工调试和验证使用。

注册表还支持运行时注册：`tool_inventory_query`、`tool_registration_propose`、`tool_registration_enable` 让模型查询库存、提出适配需求、启用已审核模板。启用后的工具进入 runtime registry、checkpoint 和 session snapshot。

### 2.3 工具调用解析

`agent/core/tool_call.py` 负责把 provider 返回的 `tool_calls` 解析成内部 `ToolCall` 对象:

- 提取 function name;
- 解析 JSON arguments;
- 把 `reason` 从 arguments 中分离出来。

这一步不做业务决策，只做 DeepSeek tool call 到 MCP `tools/call` 参数的协议适配。

### 2.4 MCP 与 Skills

当前 MCP 支持：

- `python -m agent mcp serve`
- `tools/list`
- `tools/call`
- `resources/list`
- `resources/read`
- `prompts/list`
- `prompts/get`
- `netsec://tool-inventory`
- `netsec://tool-registration-templates`
- `netsec://current-session`
- `netsec://current-context`

主 loop 当前通过 `agent/integrations/mcp_client.py` 的 `InProcessMCPToolClient` 调用这些能力。这样可以先获得 MCP 架构边界，同时避免在 Kali 本机上为每轮工具调用启动额外进程。后续如果需要接官方/外部 MCP client，可以替换 client 实现而不重写 orchestrator。

当前 Skills 支持：

- CLI `skills export/list/search/load`
- 模型可见 `skill_search` / `skill_load`
- 自动 skill 推荐进入 context

## 3. 当前还没有什么

- 还没有把 `LLMProvider` 抽成完全正式的抽象基类；现在是 provider factory + 统一返回结构。
- 还没有把 DeepSeek 模型侧协议也替换成原生 MCP client；DeepSeek 仍通过 function calling 表达 tool call，但这些 function schema 已经来自 MCP tools/list，执行也进入 MCP tools/call。
- 还没有 OpenAI/Anthropic 兼容主线。
- 还没有把模型策略和执行策略混成一个层，且不应该混成一个层。
- 还没有让未知 Kali 二进制自动变成可执行工具；未知工具只能形成提案，必须开发者补 adapter/schema/policy/parser。

## 4. 后续接口演进

### 4.1 统一 Provider

后续可以继续抽成更正式的接口:

```text
LLMProvider.generate(messages, tools, runtime_context) -> LLMResult
```

然后把:

- DeepSeek 官方 API
- Ollama / DeepHat
- 未来其他兼容接口

都适配到同一个返回结构里。

### 4.2 MCP 暴露

当前已经把同一套 registry 以 MCP server 形式导出，后续要增强:

- tools: 工具能力;
- resources: 运行状态、证据索引、目标清单;
- prompts / workflows: 阶段经验与固定流程模板;
- skills/search/load: 让 MCP 客户端也能显式加载复现经验;
- run/session 管理: resume、watch、bundle、trace。

### 4.3 Skills 沉淀

Skills 更适合沉淀阶段经验:

- ActiveMQ 识别与验证思路;
- Windows 服务枚举经验;
- Metasploit 搜索/检查流程;
- 报告写作模板;
- 高风险门控说明。

## 5. 工程取舍

当前接口设计刻意使用了较多手写代码，而不是引入重框架:

- 配置与模型都用 dataclass;
- provider 调用用标准库 HTTP;
- tool schema 由 registry 动态生成;
- 控制协议是显式 JSON;
- 失败、超时、门控都进上下文和证据层。

这不是偷懒，而是为了把 Agent 的行为压到最容易调试、最容易迁移、最容易审计的形式。

## 6. 接口变更验收标准

凡是修改接口，都至少满足下面几点:

1. 模型仍然只能通过受控 tool schema 选择动作;
2. 策略层仍然能阻断越界、降级或要求确认;
3. 证据层仍然能记录原始输入、输出和决策;
4. CLI 和文档仍然能看懂当前接口状态;
5. 新接口不能破坏现有 DeepSeek 主线运行。
