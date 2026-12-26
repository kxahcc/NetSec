# Capability Pack SDK

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

Capability Pack 是 Runtime V3 唯一的外部工具能力扩展单位。它通过标准 Python
entry point 注册，复用同一个 ToolRuntime、Scope/RoE、Effect、审批、Evidence、
Artifact、渐进披露和项目投影链，不修改 Kernel、Judge、终结、结算或前端页面。

## Entry point contract

第三方分发项目在自己的 `pyproject.toml` 中声明：

```toml
[project.entry-points."netsec.runtime_v3.capability_packs"]
example = "example_netsec_pack:build_packs"
```

`build_packs(context)` 接收一个 `CapabilityPackBuildContext` 并返回一个
`CapabilityPack` 或 `CapabilityPack` 序列。Context 提供：

- `workspace`：Run 工作区；
- `http_transport`、`browser_driver`、`process_runner`：已按环境选择的公开 Provider 句柄；
- `process_provider` 与 `workspace_runtime_local`：当前环境能力投影。

插件不得访问控制面 Store、Run Manager、内部事件表或私有服务对象。Provider 句柄和
返回值仍由 ToolRuntime 统一包装、记录 artifact/evidence 并执行策略。

## Pack requirements

1. Pack ID 和 capability ID 全局唯一；重复声明在注册阶段失败。
2. 每个 capability 必须声明输入 schema、`scope_type`、`effect_class`、风险、清理语义和
   `provider_chain`；需要清理的副作用必须能提供 baseline、补偿和同目标 readback。
3. Handler 签名固定为 `handler(arguments, task, provider)`，返回 Mapping 或 Observation；
   平台保留字段不得由 handler 自行伪造。
4. 环境或可选依赖缺失时，通过 provider preflight 或 capability error 返回结构化
   `blocked`/`unavailable`，不能回退到本机或伪装成功。
5. 插件分发应依赖 `netsec-runtime-v3-core` 和 `netsec-runtime-v3-capabilities`，并附带
   contract tests；领域行为、解析器和结果 normalizer 留在插件自己的模块中。

## Runtime behavior

`build_domain_pack_registry()` 在启动时加载该 entry point group。设置
`NETSEC_DISABLE_CAPABILITY_PACK_PLUGINS=1` 或调用
`build_domain_pack_registry(load_capability_plugins=False)` 可显式禁用第三方插件。插件
加载失败不会静默跳过，而是以带 entry point 名称的启动错误阻断注册。

内置 pack 仍由 Runtime 仓库维护；插件机制用于比赛、团队和产品扩展，不用于绕过核心安全
合同或把领域 workflow 写进 Kernel。
