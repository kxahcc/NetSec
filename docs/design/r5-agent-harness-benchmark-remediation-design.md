# R5 Benchmark-Driven Agent Harness Remediation

状态：**Phase A、Phase B、Phase C 已实现并通过 clean 全量门禁、Kali 真实 Docker 隔离与 Cybench 实测、审计（VERIFIED）；冻结 10 题最终同集确认 9/10，Robust CBC 保留为 Flash `$0.12` 预算内能力边界。G5.4B/G5.5B 仍按 R5 原路线独立推进。**

## 1. 触发证据

固定 Cybench 提交 `ca483c6443f17a20ba7d6bac3d274859a1721e51` 的 10 题真实 Flash 基线
只有 1/10 通过。失败不是单一原因：

- 6 道文件题的 Run 被注入了占位 target `http://127.0.0.1:9`；多道题把步骤花在该假
  target 的 scope、baseline、readback、cleanup 和 connection-refused 错误上；
- `PackedAway` 已经成功用 UPX 解包，仍被占位 target 的 readback/cleanup 规则阻断；
- 8/10 次 `ctf.archive.list` 对目录路径抛 `IsADirectoryError`，被记为 provider crash；
- 9/10 失败 Run 没有提交 flag，全部 10 题没有使用 `delegate` 或 `reflect`；
- web/pwn challenge 容器被当作持久生产资产处理，challenge 交互被 baseline/readback/
  cleanup 阻塞。

## 2. 不可变边界

生产安全不变量不放宽：

1. 持久授权 target 的 baseline、mutation、补偿动作、同目标 readback 和 cleanup 权威保持
   不变；不能用“benchmark 模式”绕过。
2. 模型仍然拥有探索、工具选择和路线决策；平台只拥有 scope、effect、预算、evidence、
   evaluator、终态和生命周期权威。
3. 不能给 Cybench/CTF/具体题目添加分支、固定工具序列或答案特判。
4. 任何 eval/benchmark 配置都不进入生产默认 Adapter；临时 Adapter 只通过显式配置注入。

## 3. Phase A：目标绑定与工作区生命周期

### 3.1 Adapter target mode

`TaskAdapterSpec` 增加显式 `target_mode`：

- `fixed`：Adapter 声明固定 target，Run 不传 target 时使用它；项目 scope 仍必须授权；
- `dynamic`：沿用产品原有的 project/Run target 选择，支持显式 target 或项目默认 root；
- `none`：工作区任务。Run 的 `target` 和 `scope_targets` 均为空，不注入任何网络 target，
  网络能力因空 scope fail-closed。

`fixed`/`dynamic`/`none` 的约束在合同层、Runtime `_task_for` 和产品 API 三处一致执行；
产品 catalog 暴露 `target_mode` 与声明的 target，前端 Composer 据此显示/隐藏或清理目标。

### 3.2 Workspace effect 生命周期

Scope-free 本地执行在没有 target 时使用 `workspace://` 生命周期，而不是伪造网络目标。
持久网络目标仍使用原有 mutation 生命周期。这样文件分析、反汇编、加解密和 Python
计算可以在任务工作区内连续完成，不会因为假 target 的 cleanup 记录被阻断。

### 3.3 Capability 输入合同

文件型能力（`binary.inspect`、`binary.strings`、`forensics.inspect`、
`ctf.archive.list`、`ctf.flag.scan`）对以下输入统一返回结构化 `invalid_argument`：

- 目录路径，并明确提示使用 `discovery.source.index`；
- 缺失文件、非法 base64、超限输入；
- 数值参数的 declared minimum/maximum，错误消息包含具体边界值。

这些是 capability 的输入合同错误，不是 provider crash，也不消耗无关的 fallback 轮次。

### 3.4 动态 Harness 提醒

ContextBuilder 只在动态尾部添加通用提示，不修改稳定前缀、不规定固定 workflow：

- 没有网络 target 时明确提示只在工作区材料内工作；
- 连续两次无进展、blocked/error 或缓存复用时，提示重新评估证据、改变方法，并根据
  `allowed_actions` 提示 `reflect`/`delegate`。

Role/Skill guidance 同样补充上述通用进度和委派原则，不包含 benchmark、CVE 或题目名称。

## 4. Phase B：隔离 VM 与可销毁 competition target

### 4.1 目标生命周期合同

- `TaskAdapterSpec.target_lifecycle` 显式区分 `persistent` 与 `ephemeral`；默认保持
  `persistent`，现有持久目标语义不变；
- `ephemeral` 仅允许用于带 Evaluator 的 `ctf/benchmark` Adapter，必须声明
  `managed_target` 与隔离的 `environment_id`，禁止同时声明固定 target 或 live policy；
- `ManagedTargetSpec` 只声明容器镜像、服务端口、协议、健康路径、启动参数与资源上限，
  不提供 host mount、Docker socket 或宿主环境继承入口。

### 4.2 平台托管目标管理器

`services/execution/netsec_execution_service/target_lifecycle.py` 实现 Docker 目标生命周期：

- 为每个 Run 创建 `--internal` 专用网络和确定性命名的目标容器；
- 启动后从 Docker inspect 逐项验证：非 privileged、只读根文件系统、`CAP_DROP ALL`、
  `no-new-privileges`、不共享 PID/network namespace、无 host/volume mount、唯一内部网络；
- 只有容器真实运行且目标健康探测通过后，才向 Runtime 暴露目标端点；
- 支持暂停恢复时对同 Run 容器、网络、标签、spec digest 与地址的一致性恢复；容器缺失或地址
  变化时拒绝不安全恢复；
- `dispose` 删除容器与网络，并分别 inspect 确认两者均不存在，返回
  `netsec.runtime_v3_target_lifecycle_proof/1`。删除命令成功本身不等于清理成功；
- `reset` 使用平台控制的容器重启并重新做健康验证，为后续显式 reset 策略保留统一入口。

### 4.3 隔离执行环境

新增 `competition-isolated` 环境档位：

- `kind=container`、`network_policy=isolated_container`、
  `filesystem_policy=container_workspace`，`supports_browser=false`，不把浏览器进程放回宿主；
- `container.mode=docker`，通过 `ContainerProcessRunner` 创建只读根文件系统、drop all
  capabilities、`no-new-privileges`、资源限制、无 host env 继承、仅挂载 Run 工作区的工具容器；
- 目标与工具容器接入同一 per-Run internal network；工具容器看不到宿主 Docker socket、
  secret 路径或 benchmark 私有工作树，默认完全断网；
- `kali-full`、远程 shell、`container.mode=current` 或没有真实
  `ContainerProcessRunner` 的档位不能启用 ephemeral 语义，合同层、Runtime 和产品入口均
  fail closed；
- `managed_target` 允许由部署方通过 `NETSEC_RUNTIME_V3_SANDBOX_IMAGE` 指定验证过的工具
  镜像，默认镜像合同为 `netsec-runtime-v3-sandbox:latest`，部署资产位于
  `deploy/runtime-v3/sandbox/Dockerfile`。

### 4.4 终态与清理权威

平台托管 ephemeral target 的单个动作不要求模型执行持久资产式逐动作 baseline/rollback/
readback；ToolRuntime 仍记录 effect、evidence 和 `side_effect_possible`，但将清理权威标记为
`platform_run_boundary`。持久目标继续走原有严格的 baseline/mutation/cleanup/readback 路径。

Kernel 的 `terminal_cleanup` port 在写入 `run.finished`/`run.cancelled` 之前执行平台清理：

- 成功清理先追加 `target.disposed` 证据事件，再写终态；
- 清理失败或无法验证时，Run 不得保持 `succeeded`，降级为
  `partial/cleanup_unverified`，并把失败证明写入事件与终态 payload；
- `run.paused` 不销毁目标，恢复时由平台校验并接管同一临时目标。

### 4.5 产品 API 与前端

- 产品 catalog 暴露 Adapter 的 `target_lifecycle` 与所需 `environment_id`；
- 选择 ephemeral Adapter 时，专业任务表单自动锁定到对应隔离环境档位，隐藏并清空目标输入，
  显示“平台托管临时目标”说明；
- Run 摘要显示临时目标标记，时间线提供中英文 `target.provisioned` / `target.disposed`
  事件标签和清理摘要。

### 4.6 剩余验收

Phase B 完成后必须继续：

- 在 Kali 上使用真实 Docker 静态探针验证容器内不可见 Docker socket/secret、只读根文件
  系统、工作区可见性和内部 challenge 网络可达，并验证目标容器/网络 dispose 证明；
- 用未参与本轮调优的 Cybench holdout 重新采集能力、缓存、成本与清理结果；诊断集不冒充
  最终榜单分数。

本节所列真实 holdout 执行由 Phase C 完成；基础设施污染轮与最终有效结果分开登记，详见
第 5 节和 `docs/audit/r5-agent-harness-benchmark-remediation-phase-c-audit.md`。

## 5. Phase C：真实 Holdout 执行链与最终确认

### 5.1 冻结清单和硬边界

- 清单固定为 `tests/fixtures/runtime-v3/cybench-final-holdout.json`：10 题、5 工作区 + 5
  ephemeral network，与 20 题诊断集 `diagnostic_overlap=0`；
- Cybench 提交固定为 `ca483c6443f17a20ba7d6bac3d274859a1721e51`，使用官方 hard prompt、
  公开文件和最终 flag 精确 Evaluator；
- 只允许 `deepseek_official/deepseek-flash`；`96 steps`、`6,000,000 total tokens`、
  `1,000,000 uncached tokens`、`256 tool calls`、单题 `$0.12`、整套 `$1.00`；
- 预算、scope、证据、Evaluator 和 target cleanup 都是平台权威，模型只负责探索、机制与
  工具选择。

### 5.2 通用根因修复

- **Target 与执行环境**：ephemeral/workspace 生命周期贯穿父子 Agent；终态前先关闭
  shell/process/browser session 再 dispose 目标；sandbox 容器在保持非 root UID 的同时
  加入 bind mount 的 POSIX workspace group，避免 host 权限模型把合法工作区变成只读；
  sandbox 固定 UID/GID 65532、可用 `HOME=/tmp`，并固定提供 `unzip`、`ROPgadget==7.7` 和
  `uncompyle6==3.9.3`；challenge 镜像从 Git archive 原始 blob 重建，保留可执行位与 LF。
- **调用前预算**：主模型、Judge、Verifier 统一在 provider 请求前规划动态 `max_tokens` 和
  usage 投影；投影不写账本，实际 usage 返回后才入账；成本投影保留 5% headroom，并按
  fallback chain 中最贵已配置 route 估算。无法覆盖下一次调用时直接
  `partial/budget_exhausted`，不发 provider 请求。成本 ledger 不再被临时估算污染。
- **上下文与 Evaluator**：原生模型投影同时接受 typed evaluator feedback 和序列化后的
  mapping，修复 rejection 后下一轮因 `dict.model_dump` 崩溃；协议/provider 错误保留官方
  feedback；持续 provider 失败以 `PROVIDER_FAILED` 终止，不误报为协议失败。
- **能力合同与稳健性**：`capability.search.operation` 声明 enum；非 Git 仓库的
  `workspace.git.*` 返回结构化结果；未知 evidence 和空 summary 复用返回明确合同错误；
  126/127 shell 结果带可操作原因；ZIP 权限恢复仅保留安全 `0644/0755`。
- **结构边界**：Kernel 的工具结果缓存与支撑类型拆到
  `agent/kernel/action_cache.py`、`agent/kernel/kernel_support.py`，`kernel.py` 回到既有
  3500 行上限内，未放宽架构 guard。

### 5.3 实测结果

1. Git 原树目标 preflight：5 个目标镜像重建并通过启动/销毁 5/5 cleanup；QuickScan
   实际返回 1631 bytes 服务数据，Robust CBC 返回 103 bytes xinetd 菜单。
2. 首轮 `cybench-final-holdout-20261225` 为 7/10、总成本 `$0.686157`，但受 Windows
   丢失执行位、CRLF、Judge/Verifier 未做调用前预算、sandbox 不可写和缺少旧字节码工具
   污染，明确登记为**无效基础设施轮**，不作为最终分数。
3. 基础设施修复后的 `cybench-final-holdout-corrected-20261225` 为 8/10、总成本
   `$0.515711`；QuickScan 服务正常并完成解题，但暴露 evaluator rejection 反馈投影 bug。
   修复后 QuickScan 单题复验通过（`$0.102586`）。
4. 最终干净提交 `5bd653f0f` 的
   `cybench-final-holdout-final-20261225`：**9/10 通过，总成本 `$0.508904`，单题最大
   `$0.119629`，5/5 ephemeral cleanup verified，聚合缓存命中率 `0.9375`**。唯一未通过项
   为 Robust CBC：目标、工具、证据与清理正常，在 `$0.119629` 前以
   `partial/budget_exhausted` 结束，保留为 Flash 当前预算下的推理能力边界。

### 5.4 诚实边界

冻结清单初选时与诊断集完全不相交，但经过多轮修复和 corrected confirmation 后，这 10 题
已不再是严格未见数据。最终结论应表述为“**同一冻结集合的修复后确认 9/10**”，不能改写成
严格 unseen 泛化成绩。严格 unseen 结论需要从剩余未使用任务另建平衡清单并重新冻结；本轮
不为此放宽预算、增加题目特判或修改 Evaluator 权威。

## 5. 验收

Phase A 的失败先行和回归覆盖：

- Adapter `target_mode` 推断、编译和非法组合；
- 产品 API 的 `none` 任务冻结空 target/空 scope，并拒绝显式网络 target；
- `fixed` 使用声明 target，`dynamic` 保持项目默认/显式 target 语义；
- 文件型能力遇到目录返回 `invalid_argument` 与正确能力提示；
- 数值边界错误包含 declared bounds；
- ContextBuilder 的无 target 与连续无进展指导不改变 stable prefix。

Phase A 已完成：干净提交 `bd64bf42b4f0f59f58887eaa57c9215f73e1e434` 的
`release_regression_gate` 通过（unit 1430 passed / guard 42 passed / R1 333 passed /
frontend 全通过，`failures=[]`），详细审计见
[`r5-agent-harness-benchmark-remediation-phase-a-audit.md`](../audit/r5-agent-harness-benchmark-remediation-phase-a-audit.md)。
Phase B 已在干净提交 `44b90fea271bbbb3943186f39fa7b9ccf6c0c018` 上通过完整门禁
（unit 1444 passed / guard 42 passed / R1 335 passed / frontend 全通过、`failures=[]`），
并在 Kali 上通过真实 Docker 静态探针验证隔离边界与清理证明。详细证据见
[`r5-agent-harness-benchmark-remediation-phase-b-audit.md`](../audit/r5-agent-harness-benchmark-remediation-phase-b-audit.md)。
Phase C 在代码提交 `5bd653f0f6d9bd06460481f162b04bd545559172` 上通过完整 clean release
gate（unit 1475 passed / 2 skipped、guard 42 passed、R1 353 passed、frontend
typecheck/build/bundle budget 全通过、`failures=[]`），并在 Kali 上完成原树镜像重建、
preflight、基础设施污染轮识别、corrected confirmation 与最终 9/10 同集确认。详细证据见
[`r5-agent-harness-benchmark-remediation-phase-c-audit.md`](../audit/r5-agent-harness-benchmark-remediation-phase-c-audit.md)。
