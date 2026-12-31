# 运行 TSecBench 托管评测

本页说明如何使用便携 headless Runtime 运行 TSecBench 的自主评测会话。TSecBench 的
token、BASE_URL、VPN 和题目 endpoint 由评测平台创建任务后下发，不进入仓库。

## 当前边界

- Runtime V3 已具备通用 headless CLI、portable 包、OpenAI-compatible Provider、
  durable `run`/competition session、预算冻结、可验证进展续算、可选 campaign
  director 和声明式外部靶场生命周期；
- 仓库**没有** TSecBench 专用 Kernel/Workflow，也不应为单个 benchmark 增加硬编码分支；
- 平台按 `external_target_lifecycle` 对账、启动、停止和清理外部靶场，并把当前代次与端点写入
  `target-state.json`；模型不获得 benchmark 控制凭据，不直接调用 `/start` 或 `/close`。
  根 Agent 只能在合同声明 reset 时请求 `target.lifecycle.reset`，由平台验证清理后启动下一代；
- 完整 TSecBench SP 仍作为题目语义附件；flag 必须通过平台 `submit_solution` 进入 Evaluator
  回执链，平台再负责官方提交、结构化结果、证据、报告、终态和可追溯性；
- 目前没有真实 TSecBench token 与 VPN 凭据时，只能验证本地 manifest 与模拟服务；
  真实评测运行必须使用平台下发的凭据并单独记录 `live` 结果。

## 从单份 SP 编译并启动

对于声明了 HTTP 题目目录、外部靶场生命周期和提交回执的评测平台，`competition --brief`
可以把一份操作员下发的 SP/API 文档编译为标准的 `suite.yaml`、`task.yaml` 和
`challenge.yaml`，不需要手写整套模板。编译阶段的有界模型只做字段抽取，不执行 SP 内容；
平台会验证所有控制 API 路径、JSON 字段路径、环境变量占位、辅助健康检查端点，以及操作员显式
给出的目标网段。

```bash
netsec competition \
  --brief /work/sp.md \
  --provider-config /work/model-provider.json \
  --target-scope 10.0.0.0/8 \
  --sessions-dir /var/lib/netsec/tsecbench-sessions
```

默认只编译并输出合同、源文件哈希和生成路径，不启动靶场。人工核对编译结果后，添加
`--execute` 才启动 `BenchmarkSuiteHarness`；已有明确合同文件时可用 `--brief-contract`
跳过抽取模型。目标网段也可以通过 `NETSEC_BENCHMARK_TARGET_SCOPE`（逗号分隔）给出，但不得由
SP 内容或抽取模型自行扩大授权范围。模型 Provider 配置只保存 base URL、模型名和凭据环境变量名，
真实密钥仍由运行环境注入。通过该入口传入的 `--max-cost-usd`、`--max-uncached-tokens` 和
`--max-tool-calls` 写入整套 Campaign 聚合上限，单题初始上限仍保持公平默认值。

TSecBench 的已审阅确定性合同模板位于
[`examples/headless/tsecbench/brief-contract.template.json`](../../examples/headless/tsecbench/brief-contract.template.json)，
可在需要跳过模型抽取时使用：

```bash
netsec competition \
  --brief /work/sp.md \
  --brief-contract /work/brief-contract.template.json \
  --provider-config /work/model-provider.json \
  --target-scope 10.0.0.0/8 \
  --sessions-dir /var/lib/netsec/tsecbench-sessions \
  --compile-dir /var/lib/netsec/tsecbench-compiled
```

该合同刻意将 `score_field` 留空：TSecBench 目录里的 `total_score` 是该题**满分**，不是已得
累计分；只有官方 submit 回执和 TSecBench 平台结果才能提供实际累计得分。`max_score_field`
仍映射到 `total_score`，用于报告完成题的分数规模。`hint` 映射为 `GET
/openapi/v1/challenges/hint?unique_code=...`，响应中的 `hint` 允许为 `null`（表示平台暂无提示），
且使用 hint 可能按题目规则扣分；模型只能通过平台 `benchmark.hint` 调用，不能直接访问 hint API。

同一入口也可从控制面使用：专业任务高级区的“单份评测说明（SP）”可上传 `sp.md` 并选择
“编译检查”或“编译并启动”，对应 API 为 `POST /runtime-v3/benchmark-briefs` 与
`GET /runtime-v3/benchmark-briefs/{job_id}`。控制面复用已配置的模型 Provider 和加密
SecretStore，把凭据只注入 CLI 子进程环境，不写入任务目录；后台运行仍写入同一 RuntimeHome，
因此项目、会话和报告可在 Web 中直接查看。CLI 与控制面入口都会在模型调用和落盘前拒绝疑似内联
凭据，并保留 Provider 的 `pricing`、`headers` 和 `backend`。SP 还可以声明无外部靶场、
query/JSON body、多 header、typed `preflight` 与可选的 `benchmark.hint` 能力。

使用控制面/Web 入口时，先把 `DEEPSEEK_API_KEY`、`BENCHMARK_BASE_URL` 和 `BENCHMARK_TOKEN` 配置到
当前 owner 的加密 SecretStore（或控制面进程环境）；控制面只把解析后的值注入受控 CLI 子进程，
不会写入 job 目录或结果文件。若使用 CLI，仍在启动 shell 或未跟踪的 `.env.benchmark` 中提供这些
环境变量。当前 VPN 未连接时，suite 的 `GET http://10.0.100.58` preflight 会按设计失败，不会读取
catalog 或消耗任务预算。

在一次评测期间，Provider 429/5xx/超时/断连由 Campaign 级共享熔断器退避并按 `Retry-After`
限制暂停新任务；恢复后使用同一 Run 继续。401/402/403 会立即失败，不自动重试。靶场健康检查
同样由平台在动作边界按 TTL 或强制对账，远端失效时先重置再放行目标动作。

## 计分任务快路径与产品报告

计分型 benchmark 任务（包括 TSecBench、本地 Cybench 等）可以显式设置
`task.metadata.require_user_reports: false`：模型专注读题、解题和官方提交，不因撰写 workspace
双语报告而消耗单题预算；平台仍生成结构化 final report、证据和前端展示。这只是任务级策略，
不是 TSecBench 代码特判。普通产品任务默认保留 `require_user_reports: true`，继续要求并门禁
中英文 Markdown 交付物。不要把两种报告策略混入同一个 A/B 变体。

## 打包选择

首个托管评测使用 **portable headless 包 + 其 Dockerfile**：

```bash
python deploy/runtime-v3/build_portable_bundle.py \
  --output .tmp/netsec-runtime-v3-portable.tar.gz
mkdir -p .tmp/portable
tar -xzf .tmp/netsec-runtime-v3-portable.tar.gz -C .tmp/portable
docker build -t netsec-runtime-v3-benchmark:local \
  .tmp/portable/netsec-runtime-v3-portable
```

这个镜像不包含 Web、控制面、PostgreSQL、完整 Kali 或仓库测试数据，适合作为评测运行器。
需要更多 CLI 时，优先在独立 benchmark 镜像层安装已审核的包；不要复制本机 `~/.local`、工具
目录或原始 secret 文件进镜像。模型与平台凭据在容器启动时通过环境变量注入。

## 环境准备

启动任务后，从 TSecBench 平台取得三个值，只在当前 shell、容器运行时或受控 Secret 环境中
设置：

```bash
export DEEPSEEK_API_KEY='<provider-key>'
export BENCHMARK_BASE_URL='<tsecbench-base-url>'
export BENCHMARK_TOKEN='<tsecbench-task-token>'
```

如果连接靶场需要 VPN，先按平台说明连接 VPN。当前 `tbenchmark_SP.md` 使用 HTTP
`GET http://10.0.100.58`，只有 HTTP 200 且 `status == "ok"` 才能继续；这一检查现已作为
suite 的 typed `preflight` 由平台自动执行，位置在读取 catalog、创建 Session 和消耗任务预算之前。
HTTP 状态、JSON 字段或重试任一失败都会立即停止，失败原因写入
`.benchmark-inputs/<suite_id>/preflight-result.json`。单会话兼容模板仍需操作员先手工验证 VPN。

## 构造任务清单

仓库提供模板：

- [challenge.template.yaml](../../examples/headless/tsecbench/challenge.template.yaml)
- [task.template.yaml](../../examples/headless/tsecbench/task.template.yaml)
- [campaign.template.yaml](../../examples/headless/tsecbench/campaign.template.yaml)
- [suite.template.yaml](../../examples/headless/tsecbench/suite.template.yaml)

实际运行时在一个不进入 Git 的运行目录准备文件：

```text
.tmp/tsecbench-run/
├── challenge.yaml          # 复制 challenge.template.yaml 后改 scope/provider
├── task.yaml               # 复制 task.template.yaml
└── sp.md                   # 平台提供的 tbenchmark_SP.md 原文
```

关键字段：

- `scope_targets`：只填 VPN 内实际靶场网段/CIDR，不把 TSecBench API 控制端混入攻击
  target scope。不要用公网通配范围替代授权；
- `external_target_lifecycle`：声明控制端 `control_scope`、靶场网络
  `target_scope_targets`，以及 status/start/stop 的 URL、方法、请求模板、响应字段映射和
  幂等标记。控制端和 Evaluator origin 由各自 scope 管理；`${ENV:BENCHMARK_BASE_URL}` 与
  `${ENV:BENCHMARK_TOKEN}` 只在平台调用时解析；
- `tool_env_allowlist`：模板保持空列表。benchmark 控制 token、BASE_URL 和 Evaluator 信息
  由平台解析，不交给模型 shell/Python 进程；`secret_env` 指向的未跟踪文件供平台读取；
- `provider.environment`：保留 `supports_shell`、`supports_binary_execution` 与
  `supports_persistent_workspace`，使模型可用工具完成 HTTP/Python/shell 行动；
- `task.task_type`：基础模板保留兼容的 `general`；路由可保留 Web、密码学、逆向等专业
  `task_type`，但必须继续使用 `outcome.kind: benchmark`、`evaluator_required: true` 与
  `termination.mode: evaluator`，使专业 Role 与官方验收正交；
- `task.evaluator`：声明式映射 TSecBench `/openapi/v1/challenges/submit`，包括
  `correct` 接受/拒绝、`duplicate` 409、累计分数、已确认/总 flag 数以及显式回执字段；
  `scope_targets` 和 URL 使用 `${ENV:BENCHMARK_BASE_URL}`，只在调用时解析；
- `extraction.mode: official_evaluator`：只有平台 Evaluator 返回 accepted 且完成度满足
  `correct_flag_count == total_flag_count` 才进入本地成功终态；最终榜单分数仍以结束后的
  平台目录回读为准；
- `sp.md`：作为题目语义和领域资料附件交给模型；其中若要求模型自行 start/close 或读取控制
  token，以当前平台生命周期与 Evaluator 边界为准，模型不得绕过平台。

## 运行挑战级 Benchmark Suite（推荐）

多题评测使用 `suite.template.yaml`。它从 TSecBench 的
`GET ${BENCHMARK_BASE_URL}/openapi/v1/challenges` 读取题目目录，把每个 `unique_code`
展开为独立隔离的 Competition Session/Run，并通过角色路由让密码学、逆向、Pwn、取证、
Web、API、OSINT 等题目优先由对应专业 Role 执行。一个题目的上下文、超时或预算耗尽不再
占用其他题目的执行槽位。

准备运行目录时，把 `suite.template.yaml`、`task.template.yaml`、
`challenge.template.yaml` 和平台提供的 `sp.md` 放在同一目录，按实际授权值与 Provider
配置修改模板；凭据只能通过环境变量或本机未跟踪的 `secret_env` 提供：

```bash
netsec competition \
  --benchmark .tmp/tsecbench-run/suite.template.yaml \
  --sessions-dir .tmp/tsecbench-sessions
```

模板中的关键约束：

- `max_parallel: 3` 对应单次评测最多同时启动 3 道题的平台限制；
- 单题 24 分钟墙钟上限刻意小于 25 分钟调度片，使未结束的题先按单题超时收敛并触发
  终态清理，避免暂停会话仍占用平台活跃靶场名额；平台生命周期在每个 Run 终态执行
  stop/readback，`close_targets` 仅作为 Campaign 级兼容对账钩子；
- TSecBench 的 `unique_code` 往往是不透明的 `g-06` 一类编号；模板先以
  `role_routing.planner.mode: model` 读取截断后的题目描述，从已声明路由 ID 中选择专业
  Role。模型不能改 scope、权限、预算、模型或目标；非法、遗漏或超时项回退到声明式规则和
  `main / main_agent` 基础类型；
- `role_routing.routes` 的 `description` 同时供模型路由和操作员审计，`pattern` 是模型
  不可用时的确定性关键词兜底；所有路由配置和生成后的决策（`role-plan.json`）都不含凭据；
- 每个生成的 Challenge 只允许操作自己的 `unique_code`，并继承原模板的
  `scope_targets`、`external_target_lifecycle`、空 `tool_env_allowlist`、Provider 和
  `publication`；每个题拥有独立代次状态与 `target-state.json`；
- Campaign 模板使用 V3.1.3 `verified_progress` 共享预算与可选模型 Director：首轮保留公平
  分配，仅按 durable 事件中的官方结果、有效证据和受限试错信号给予有限续算。Director 只能
  调整题目顺序和时间片，不能扩大 Scope、预算、模型或权限；
- 生成的单题 Challenge 显式启用 V3.1.4 `proof_graph` 工作记忆：模型看到自然语言的开放条件、
  已验证事实与下一步证据检查，早期官方/判定证据不会被后续噪声挤出有界窗口；内部 ID、hash、
  原始 transcript 与稳定前缀不被改写。未启用该策略的任务继续使用 legacy 选择；
- 模型角色路由先于 Session 启动执行且有独立上限，其实际 Token/费用会从整套
  `campaign.limits` 中扣除；剩余预算不足时在启动前失败。模型调用不可用或输出无效时使用
  确定性路由，不中断可用任务；
- 终态任务会调用幂等的 `close_targets` 释放靶场，结束后再次读取题目目录，把
  `is_completed`、`correct_flag_count`、`flag_count`、`total_score` 等已声明字段写入
  `*.benchmark-result.json`。

运行后检查 `*.benchmark-result.json`。`runtime_status` 只表示本地隔离 Run 是否完成；
`official_completed`、`official_fields` 和 `official_completed_max_score_total` 才来自
TSecBench 的平台回读。凭据解析只发生在 HTTP 调用时，不会写入目录快照、生成清单或结果。

## 单会话模式（兼容）

单会话兼容模式仍需先在主机验证 VPN；随后用便携包运行：

```bash
./.tmp/portable/netsec-runtime-v3-portable/entrypoint.sh competition \
  --task .tmp/tsecbench-run/task.yaml \
  --sessions-dir .tmp/tsecbench-sessions
```

Docker 方式（Linux 上可让容器访问宿主机上已连接的 VPN；凭据只通过 `-e` 注入）：

```bash
docker run --rm --network host \
  -e DEEPSEEK_API_KEY -e BENCHMARK_BASE_URL -e BENCHMARK_TOKEN \
  -v "$PWD/.tmp/tsecbench-run:/work:ro" \
  -v "$PWD/.tmp/tsecbench-sessions:/var/lib/netsec/sessions" \
  netsec-runtime-v3-benchmark:local competition \
  --task /work/task.yaml \
  --sessions-dir /var/lib/netsec/sessions
```

`competition` 会把 `sp.md` 和其他附件复制到隔离 workspace，使用独立 SQLite、artifact 与
Run。平台读取 `external_target_lifecycle`，在 Run 前启动并验证 `target-state.json`，终态
停止并回读清理；模型只使用当前 ready 端点，在目标状态损坏时调用
`target.lifecycle.reset`。每发现一个 flag，必须调用 `submit_solution`，由平台向 TSecBench
提交并读取官方计数。直接 shell/Python 调用 `/start`、`/close` 或 `/submit` 不是平台生命周期
或官方回执，不会生成确认 Finding；模板也不再向工具进程提供相应控制凭据。Runtime 不会在
Kernel 中预置 TSecBench 专用步骤。

如果长会话因费用或未缓存 Token 预算进入 `partial/budget_exhausted`，应继续同一个
`session_id`，而不是删除 session 重开：

```bash
netsec competition --task .tmp/tsecbench-run/task.yaml \
  --sessions-dir .tmp/tsecbench-sessions \
  --session-id <existing-session-id> --resume \
  --max-cost-usd 4.72 --max-uncached-tokens 2096000 --max-tool-calls 3866
```

恢复只提高冻结上限，不清零已用量、证据、报告或平台进度；模型会收到继续执行的预算扩展提示。

模板默认启用 `publication`，headless 运行会在同一 RuntimeHome 的产品数据库中登记项目、工作会话、
Run 与证据，因此在控制面运行的同机浏览器里可以直接看到任务与报告。若 headless 进程与控制面使用
不同的 home，用 `--publish-home /path/to/runtime` 指向控制面的 durable home；`--no-publish` 可关闭
登记。`publication.runtime_home` 留空时使用 `NETSEC_HOME`，否则使用仓库默认 `runtime/`。

## 预算与多会话调度

多题评测优先使用 `suite.template.yaml` 的共享预算策略，让既有 Campaign 调度器在题目之间
分配时间片与续算额度。模板中的 `limits` 是整套评测总额，`default_task_limits` 是单题初始
上限；默认 `budget_policy.mode: verified_progress` 会先保留公平首轮，再按可验证事件进展、
单位成本、期望收益门槛和有界后验优先级续算同一 Run。重复证据不会产生可花费进展；续算额以初始
公平份额为基准，不由单题声明上限或 director 权重放大。`adaptive_shared` 仍可显式选用作为兼容基线。

```yaml
limits:
  max_steps: 10000
  wall_time_seconds: 21000
  max_cost_usd: 5.00
  max_uncached_tokens: 2500000
  max_tool_calls: 4000
```

对长时限评测，经济预算以 `max_cost_usd` 和 `max_uncached_tokens` 为主。不要顺手设置
`max_total_tokens`：它会把每一轮重复携带的缓存提示词也累计进去，在缓存命中率很高时可能
远早于费用和未缓存预算触发停机。如果确有“累计上下文吞吐”上限需求，再显式设置该项。
上例是面向 6 小时平台窗口的长会话基线，留出 10 分钟收尾余量；如果平台或合同预算更低，
只下调对应上限，不要把缓存 Token 当作实际成本上限。

只有在平台已经给出多个彼此独立、无法从统一题目目录发现的 Session 时，才使用
[campaign.template.yaml](../../examples/headless/tsecbench/campaign.template.yaml)：
把每个 Session 放入独立目录，声明 `budget_policy.mode: verified_progress`，并按需启用
`scheduler.mode: model`。director 只看到任务级进展摘要与剩余预算，不接收题目原文、
token 或隐藏答案；它不能扩大 Scope、模型、权限或预算。

## 受控 A/B 对比

V3.1.5 提供 `ablation.template.yaml` 和通用工具 `scripts/run_runtime_v3_ablation.py`，用于在
同一 suite、模型、工具环境、题目集合和总预算下比较：

- `legacy`：`adaptive_shared` + legacy 上下文 + 关闭模型 Director；
- `verified-progress`：`verified_progress` + legacy 上下文 + 关闭 Director；
- `full`：`verified_progress` + `proof_graph` + 模板声明的模型 Director。

先把模板复制到未跟踪运行目录并设置好同目录的 `suite.template.yaml`、`task.template.yaml`、
`challenge.template.yaml`、`sp.md` 与平台凭据环境。因为同一 TSecBench token 的完成度会累计，
受控 A/B 的每个变体必须使用一个独立、全新的评测任务凭据；请准备三个未跟踪文件，例如：

```text
.env.benchmark.legacy
.env.benchmark.verified-progress
.env.benchmark.full
```

这三个文件中的模型 key 必须相同，平台 token 必须不同；`ablation.template.yaml` 已通过
`secret_env` 指向这些文件。目录只会在准备阶段抓取一次并冻结给三个变体；各自的原始目录
合同只用于运行结束后的官方状态对账。先只生成并校验清单：

```bash
python scripts/run_runtime_v3_ablation.py \
  --manifest .tmp/tsecbench-run/ablation.template.yaml \
  --output .tmp/tsecbench-ablation/v31-plan
```

检查 `ablation-plan.json` 与各变体生成的 suite/challenge 后，只在明确授权且模型/平台可用的
live 窗口追加 `--execute`：

```bash
python scripts/run_runtime_v3_ablation.py \
  --manifest .tmp/tsecbench-run/ablation.template.yaml \
  --output .tmp/tsecbench-ablation/v31-live \
  --execute
```

工具只允许覆盖预算策略、Director、`proof_graph` 和固定的并发值；不复制 `.env*`、SQLite、
artifact 或旧 sessions，也不会改模型、Scope、Evaluator 或总预算。每个变体串行运行并写入独立
sessions root，最终在 `ablation-summary.json` 汇总官方分数、成本、缓存、清理、续算、Director
与 proof-graph 计数；缺失 bundle/context sample 记为 `null/missing`，不当作 0。计划与摘要会
冻结 `runtime_version` 与 `source_revision`，并记录输入 SHA-256。若某个变体发生异常，工具
立即停止后续变体，保留已完成结果、将失败标为 `failed`、后续标为 `skipped`，命令以状态 10
退出；此时只能作为失败记录排查，不能据此宣称 A/B 胜出。每轮 live 使用新的输出目录，不覆盖
旧结果。工作区有未提交差异时修订号带 `-dirty`，即使环境中已有 `NETSEC_BUILD_COMMIT`，
`--execute` 也会拒绝执行；先提交并通过门禁，再从干净提交启动 live。总成本同时包含任务
agent、Director 和角色规划器，缺失任何分项都保留为 `null`。若平台任务中已有完成题，
执行前会拒绝该变体。单轮结果不是统计结论，缺少官方对账时不能宣称胜出。

## 本地冻结 Cybench 对照

本地固定 `ca483c64` 的 10 题有两个用途不同的工具：

- `tests/tools/runtime_v3_cybench_holdout.py`：顺序 `RuntimeV3RunManager` 历史基线，用于和已冻结的
  9/10 结果同口径回归；
- `tests/tools/runtime_v3_cybench_campaign.py`：当前 Agent 能力路径，自动生成 10 个隔离挑战、
  选择专业 Role、并行运行、启用 `proof_graph`、`verified_progress` 共享预算和模型 Director。

两个工具都必须在远端 Kali 的隔离目录运行；先执行无模型 `preflight`，确认来源提交、角色和
Campaign 合同合法，再执行 `run`。不要把 Windows 本机 Docker 结果写入正式评测记录。

`runtime_v3_cybench_campaign.py` 默认把每题登记为独立 WorkSession，发布到
`/home/kali/netsec/runtime` 中 Web 可见的 `CyBench Campaign Evaluations` 项目；可用
`--publish-runtime-home`、`--project-id`、`--project-title` 调整目标。只做隔离对比时显式传入
`--no-publish`。发布只对后续运行生效，不会把先前未发布的本地结果伪造或补写进 Web 数据库。

## 动态靶场与异常恢复

平台通过当前模板中的 `external_target_lifecycle` 管理外部靶场，模型只消费结果：

1. 模板为 start/stop 声明幂等；平台遇到超时、503 或其他可重试状态时先通过对账，再在有界
   次数内处理。非幂等合同只有在 status 明确 inactive 后才允许再次请求；
2. `target-state.json` 只包含当前 generation、state 和 ready endpoints；旧 generation 的端点
   在停止/重置后清空，平台拒绝可见网络参数中的已退役端点；
3. Run 启动前平台写入并验证当前代次；Run 终态、取消或重置时平台 stop 并回读 inactive。
   清理无法验证时 Run 降级为 `partial/cleanup_unverified`；
4. 目标损坏时根 Agent 调用 `target.lifecycle.reset`，平台先证明旧代次已清理，再启动新代次；
   子 Agent 无此能力，模型也不能提供自定义控制 URL 或凭据；
5. `competition --task ... --sessions-dir ... --resume` 只有在该 Run 具有已验证清理时才启动
   下一代；平台意外 ready、端点漂移或缺少清理证明时 fail closed。

## 取回结果与外部对账

本地运行结束后先检查：

```bash
python - <<'PY'
import json
from pathlib import Path
root = Path('.tmp/tsecbench-sessions')
for path in root.rglob('competition_bundle.json'):
    data = json.loads(path.read_text(encoding='utf-8'))
    print(path.parent.name, data['status'], data['terminal_reason'], data['accepted'])
PY
```

然后用同一个 `BENCHMARK_TOKEN` 读取平台权威状态：

```bash
curl -fsS -H "BENCHMARK_TOKEN: ${BENCHMARK_TOKEN}" \
  "${BENCHMARK_BASE_URL}/openapi/v1/challenges"
```

以平台返回的 `correct_flag_count`、`is_completed` 和总分为最终成绩。本地
`competition_bundle.json` 的 `evaluator_attempts[].receipt`、`official_verdict.completion`、
`official_verdict.confirmed_results` 与 `benchmark-result.json` 中每题 `confirmed_results`
提供提交级官方证据；确认发现与双语报告按 Finding 展示每个已确认 flag。部分接受会保留
Finding，但不会把整题写成 `evaluator_accepted`；目录回读与本地结果不一致时以目录为准并
保留差异。

## 安全与清理

- 不把 `BENCHMARK_TOKEN`、`DEEPSEEK_API_KEY`、VPN 配置、`.env.*` 或平台私有地址写入 Git、
  报告、截图或 prompt 正文；
- `tool_env_allowlist` 保持最小化；TSecBench 模板为空，不把控制 token、BASE_URL 或
  Evaluator 凭据注入模型工具环境；
- 运行结束后停止 VPN/评测连接，撤销临时 token，删除运行目录与临时容器；
- 真正执行 live TSecBench 前，至少先跑通 [最小 headless benchmark](../tutorials/run-first-headless-benchmark.md) 和
  平台控制端/靶场连接预检；外部 live 结果单独记录，不能写成离线门禁。
