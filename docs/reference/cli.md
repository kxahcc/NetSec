# CLI 参考

入口命令为 `netsec`。`--help` 是运行时参数真值，本页列出稳定的命令分组和常用参数。

```bash
netsec --help
netsec <command> --help
```

## 通用参数

大多数需要运行目录的命令支持：

- `--home <path>`：durable home，默认 `NETSEC_HOME` 或仓库 `runtime/`；
- `--json`：输出机器可读 JSON。

## 初始化与诊断

### `netsec init [--home PATH] [--json]`

创建版本化 durable 布局；不覆盖已有配置、密钥、状态或构建物。

### `netsec doctor [--home PATH] [--probe] [--environment PROFILE] [--strict] [--json]`

检查 Python、核心依赖、目录、profile、控制面、Web 构建、SSH/Docker 等启动条件。

- `--probe`：执行有界进程、浏览器或选定环境的探测；
- `--environment <profile>`：为指定 profile 运行环境 readiness；
- `--strict`：将必要项缺失作为失败返回。

## 运行服务

### `netsec serve [--home PATH] [--host HOST] [--port PORT] [--auth|--no-auth]`

额外参数：

- `--database-url`：覆盖控制面数据库 URL；
- `--no-auto-recover`：关闭启动时恢复；
- `--no-background-services`：关闭自动恢复、持续任务和触发器后台服务；
- `--check`：校验并构建应用后退出，不绑定端口。

默认 `--auth` 开启，`--no-auth` 仅用于可信本机调试。

### `netsec worker [--home PATH] [--once] [--no-auto-recover]`

执行恢复、持续任务 tick 和触发器调度。`--once` 用于单次有界维护。

## 执行环境

### `netsec env list|show|check|remove`

```bash
netsec env list
netsec env show kali-full
netsec env check kali-full --probe
netsec env remove local-dev
```

### `netsec env add local|ssh|docker|mcp`

`add` 写入操作员覆盖并取代同 ID 的旧覆盖。常用参数：

| 子命令 | 关键参数 |
| --- | --- |
| `local` | `--browser`、`--browser-executable`、`--workspace`、`--network-policy` |
| `ssh` | `--host`、`--user`、`--port`、`--known-hosts`、`--identity`、`--remote-workspace`、`--capability-worker`、`--browser-worker` |
| `docker` | `--image`、`--network-mode`、`--memory`、`--cpus`、`--pids-limit`、`--workspace-mb` |
| `mcp` | profile 仅声明远端 MCP 执行边界 |

公共参数包括 `--pack`（可重复）、`--approval-policy manual|auto`、`--timeout-seconds`。

### `netsec env mcp add|list|probe|remove`

```bash
netsec env mcp add organizer-tools --transport http --url https://example/mcp --credential-env ORGANIZER_MCP_TOKEN
netsec env mcp probe organizer-tools
```

`--transport` 为 `stdio` 或 `http`；stdio 用 `--command-json` 传递 argv 数组。

## Headless 与竞赛

### `netsec run --task FILE [--resume] [--max-steps N] [--max-cost-usd X] [--max-uncached-tokens N] [--max-total-tokens N] [--max-tool-calls N]`

执行声明式 challenge YAML。`--resume` 恢复相同任务。`limits` 除步数与墙钟时间外，还接受
`max_cost_usd`、`max_uncached_tokens`、`max_total_tokens`、`max_tool_calls` 四类预算上限。
恢复 partial/budget_exhausted Run 时，可直接用上述 `--max-*` 参数追加预算，不必修改原 challenge
文件或新建 Run；追加只提高冻结上限，不清零已用量。`max_total_tokens` 会把缓存命中的提示 Token
也累计进去，长会话应优先用 `max_cost_usd` 与 `max_uncached_tokens` 控制预算，仅在确有累计上下文
吞吐上限需求时设置 `max_total_tokens`。

### `netsec status|pause|cancel|resume --task FILE`

检查或控制 headless Run；`resume` 除 `--max-steps` 外也接受 `--max-cost-usd`、
`--max-uncached-tokens`、`--max-total-tokens` 与 `--max-tool-calls`。

### `netsec competition (--task FILE | --campaign FILE | --benchmark FILE) [--sessions-dir DIR] [--session-id ID] [--resume] [budget overrides]`

为竞赛任务使用隔离的 durable session 生命周期。竞赛 task YAML 的 `limits` 同样接受上述预算上限；
`--campaign` 会按 `max_parallel` 调度多道题，先按单题与整套预算做预留校验，再让每题运行于独立
Session；调度按 `time_slice_seconds` 轮转，切片到期是协作式暂停并重新排队，不是判题失败。单题预算
耗尽、超时或失败不会吞掉其他任务的预算，也不会阻止后续题启动。Campaign YAML 可通过
`scheduler.mode: model` 启用受约束的模型 director（可选 `provider_from_task`、`model`、
`max_decisions`、`max_output_tokens`、`max_cost_usd`、`max_total_tokens`、
`max_uncached_tokens`、`min_time_slice_seconds`）；它只决定公平波次顺序与切片，不扩大权限或预算。
省略 `scheduler` 时使用无额外模型调用的持久进展轮转；模型输出非法或预算耗尽时自动降级。
单 Session 的 `--task` 模式支持 `--max-steps`、`--max-cost-usd`、`--max-uncached-tokens`、
`--max-total-tokens`、`--max-tool-calls`；与 `--resume` 组合时在同一 session_id 上追加冻结上限并
继续原 Run。`--campaign` 不使用这些单任务覆盖参数，而由其预算策略处理续算。

`--benchmark` 读取 `netsec.runtime_v3_benchmark_suite/1` 清单：从本地或 HTTP 的 JSON 题目目录展开
每题一个独立的 competition task/session，按第一条匹配的 `role_routing` 规则绑定 Preset、Role、
task-type 和领域能力包；可选的 `role_routing.planner.mode: model` 只允许模型从已声明路由 ID
中选择并执行单次有界分类，失败逐项回退确定性规则，实际规划用量从整套预算扣除。随后交给同一
campaign 调度器并行执行。目录 HTTP URL 与请求头支持
`${ENV:NAME}` 占位符并在调用时解析；凭据不会写入快照、生成清单或结果。`close_targets` 只在
任务永久终结后调用幂等关闭接口；`reconcile_after_run` 只回读显式映射的官方完成/得分字段。
命令输出 `netsec.runtime_v3_benchmark_suite_result/1`；`--benchmark` 不接受单任务预算覆盖、
`--session-id` 或全局 `--work-session-title`，`--resume` 复用已保存的目录快照。

Headless 运行可通过 challenge YAML 的 `publication.enabled: true` 或
`--publish-home <runtime-home>` 登记到 Web 控制面使用的同一产品数据库；`--project-id`、
`--project-title`、`--work-session-title` 可覆盖自动登记信息，`--no-publish` 可关闭。`run`、`resume`、
`status`、`pause`、`cancel` 与 `competition` 接受这些参数。登记的项目、工作会话和 Run 会出现在项目
管理、项目任务和 Agent/专业会话列表中；运行时产物仍写入控制面对应的 artifact store，且控制面恢复
线程不会重新执行标记为 `execution_owner=headless_cli` 的外部 headless Run。

## 退出码与输出

CLI 的成功/失败由进程退出码表达；机器可读数据优先使用 `--json`。不要把 `unavailable` 能力状态误当成
命令执行异常，也不要忽略真实非零退出码。

