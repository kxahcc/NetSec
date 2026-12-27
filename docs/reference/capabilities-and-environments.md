# 能力与环境模型

Runtime V3 把“工具存在”与“模型可调用”严格分开。

## 四个工具层

| 层 | 来源 | 说明 |
| --- | --- | --- |
| `agent_builtin` | Runtime 核心 | 常驻基础工具与平台能力描述 |
| `native_adapter` | 能力包内审核过的 adapter | 垃圾分类、输入校验、输出归一化与清理证明完整 |
| `external_cli` | 操作员声明的外部 CLI | 不需要逐工具写代码，但需声明固定 executable、参数、风险、scope 与可选输出投影 |
| `external_mcp` | 已批准 MCP 服务器的 schema | 服务器批准后自动生成工具描述；仍须审核和策略允许 |

即使工具未声明为 typed capability，模型仍可通过通用 executive/shell 能力调用比赛 VM 里的任意 CLI；
这种原始执行仍受 scope、审批、effect class、产物捕获和清理约束。

## 能力包与角色

- Capability Pack 是稳定注册单元，声明能力、provider、输出和依赖；
- Role/Preset 只引用能力与委派边界，不成为硬编码工作流；
- 外部能力包通过 `netsec.runtime_v3.capability_packs` entry point 扩展；
- 当前矩阵和成熟度以 [28-unified-capability-matrix.md](../runtime-v3-contracts/28-unified-capability-matrix.md) 与
  [capability-result-test-matrix.md](../design/capability-result-test-matrix.md) 为准。

## 执行环境与状态

执行环境由 `environment-protocol` 描述，常见类型为 `local_vm`、`container`、`platform_sandbox`、`remote_mcp`、
`hybrid`。每个 profile 声明允许包、支持的 provider 和资源限制。

统一健康状态：

- `available`：检查或真实探测通过；
- `unverified`：需要显式 probe 或远端执行时确认；
- `unavailable`：缺少能力、二进制、服务或凭据；
- `disabled`：当前 profile 明确关闭。

`readiness.status` 的整体结果可以是 `ready`、`degraded`、`unverified` 或 `blocked`。这些值是平台事实，
不是模型选择。

## 环境与目标语境的区别

- `TargetContext`：`lab`、`live`、`competition`，决定授权和风险语境；
- `EnvironmentProfile`：Shell/浏览器/Python/二进制/workspace 实际运行位置；
- 项目先定义允许集合，会话与 Run 再在交集中选择，启动时冻结。

## 远端环境边界

- SSH profile 必须有 known_hosts；身份、主机键和远端路径进入配置回读；
- 远端 browser 只在 `browser_worker=true` 且 provider 包含 Python/browser worker 时可用；
- 远端 Python 能力不能远端运行时不能静默回退到本机；
- workspace 同步、checksum、冲突与清理证明见
  [remote-kali-workspace-sync-design.md](../design/remote-kali-workspace-sync-design.md)。

## 外部工具与 MCP 接入

`netsec env mcp` 或 Web 设置可以注册 HTTP/stdio MCP 服务器。MCP Probe 只执行 `initialize` 与
`tools/list`，不会调用工具；发现 schema 与服务器批准是两个独立条件。

项目中未启用、环境未允许或凭据未满足的工具，必须在 inventory/readiness 中显示原因，不得悄悄暴露给模型。

