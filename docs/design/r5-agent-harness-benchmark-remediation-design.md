# R5 Benchmark-Driven Agent Harness Remediation

状态：**当前有效设计**。本文件定义 benchmark 诊断驱动的通用 Runtime/Harness 修复边界与验收方法；
阶段结果、提交号、分数、成本和外部阻塞只保存在审计账本。

## 1. 诊断边界

冻结 baseline 暴露出多类通用边界同时失效，失败并不是单一题目的技巧缺口：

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
- Host 无法路由到 Docker Desktop internal-network 容器地址时，健康探测可从同一 internal
  network 启动固定 sandbox 镜像的一次性只读 sidecar；sidecar 不挂载 host/volume、不发布
  Host 端口、drop all capabilities、启用 no-new-privileges，并受资源与 15 秒命令上限约束，
  成功或失败都清理确定性 probe 容器；
- detached `docker run` CLI 偶发在 daemon 已启动后继续等待时，只允许按确定性容器名 inspect
  并在有界可见窗口内等待后接管 Running 容器，随后仍执行完整签名/标签/网络/安全参数校验；
  network create CLI 超时同样先 inspect/验证 Run-owned 网络，再决定是否重试 create；不可读或
  不匹配继续 fail closed；
- 支持暂停恢复时对同 Run 容器、网络、标签、spec digest 与地址的一致性恢复；容器缺失或地址
  变化时拒绝不安全恢复；
- `dispose` 使用有界 kill/remove 和网络删除重试，并分别 inspect 确认两者均不存在，返回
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
- benchmark 提交、公开文件、hard prompt 和 Evaluator 版本由冻结 holdout manifest 绑定；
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
  usage 投影；投影不写账本，实际 usage 返回后才入账；成本投影保留 5% headroom 与额外
  `$0.005` 的绝对末次调用缓冲（两者均不可花），并按
  fallback chain 中最贵已配置 route 估算。无法覆盖下一次调用时直接
  `partial/budget_exhausted`，不发 provider 请求。成本 ledger 不再被临时估算污染。
- **上下文与 Evaluator**：原生模型投影同时接受 typed evaluator feedback 和序列化后的
  mapping，修复 rejection 后下一轮因 `dict.model_dump` 崩溃；协议/provider 错误保留官方
  feedback；持续 provider 失败以 `PROVIDER_FAILED` 终止，不误报为协议失败。
- **Provider 恢复语义**：provider 返回非法/截断 JSON、非标准 HTTP 响应或不完整响应时，
  分类为可重试 `invalid_response`/`transport`；局部重试耗尽后由 campaign 在同一 durable
  Run 上退避恢复，不把单次坏响应永久打开共享 circuit。认证、计费和有明确状态码的不可重试
  4xx 仍保持 terminal/fatal。真实 provider failure 保留结构化 kind、status、retryability
  与 usage，不伪装成协议成功或预算耗尽。
- **A/B 缺失覆盖**：逐题 durable DB 缺失时，依赖该 DB 的成本、Token、缓存、重复动作、
  lease 与清理聚合全部输出 `null`；只使用 campaign 官方摘要中的 completed/runtime/provider
  failure 计数，不把未分析题当 0、也不以已分析子集冒充全套成本。
- **成本与缓存计量边界**：持久预算账本区分发起调用、Provider 报告 usage、显式标记的
  投影 usage、无可用 usage 以及有有限价格估算的调用；分析器从 durable 账本重建 Task
  Runner 与调度器估算并核对 campaign 摘要舍入误差。缺失 usage 或定价保持不完整，不写 0；
  所有估算成本都不是 Provider 账单，余额差值也不作为归因证据。精确扣费声明必须取得
  Provider 请求级 usage、账单或结算对账，并覆盖折扣、延迟计费与 Provider 舍入。
- **缓存红线**：每个 measured Run 与聚合稳定期缓存命中率都必须不低于 `90%`，并按模型
  决策携带的 Provider 缓存遥测判断完整度；缺失遥测是 `not_measured`，阻断 `go`，
  不得以已测子集冒充全覆盖，也不能把无 usage 的失败尝试编进分子或分母。
- **平台工具故障隔离**：A/B 结果分别统计逃离 Runtime 边界的工具调用失败和非重试的
  `tool_crashed` Observation，两者都是 `go` 的硬阻断；普通能力输入负例仍按
  `invalid_argument` 分类，不得与平台崩溃混算，也不得把平台 OSError 降格成可重试传输。
- **低成本开发验收**：开发迭代只用 durable fixture、golden replay、fake Provider
  （含 usage 缺失与 provider failure）、fake 平台传输和 fake target/Docker 生命周期
  故障注入；真实模型或靶场只在受影响离线门禁全绿、进入显式阶段验收后才运行。
- **深路径产物与 Worker 桥接**：Windows 上 ArtifactStore 的宿主路径必须通过扩展路径完成
  原子发布、fsync 和回读，不得让超过 `MAX_PATH` 的会话目录把有效工具结果变成工具错误。
  发布在工具已执行后仍失败时必须成为不可重试的 `tool_crashed`，保留与能力效果等级一致的
  副作用不确定性，不能误报为可重试传输错误。
  Worker 从当前代次已验证 Fact 中获得有界、去重、无秘密的 `evidence_pointers`，保留精确
  `artifact_ref`，只允许原样传给 `artifact.read`；不得猜测引用或把 workspace path 当 artifact。
- **证明计划 schema 可用性**：provider-native `reflect.proof_plan` schema 明确列出允许的
  `verification_signal` 形状和叶节点限制，由平台解析继续拒绝自由文本，不以放宽验证器来减少
  模型协议错误。
- **终态清理复核**：Docker ephemeral disposal 执行有界多轮 kill/remove→inspect，只有容器
  确实 absent 才进入网络清理；kill、rm 或 inspect 的瞬时 CLI 超时只能阻止证明，不能被解释为
  清理成功。campaign 终态若仍有 `cleanup_verified=false`，A/B hard gate 保持失败。
- **能力合同与稳健性**：`capability.search.operation` 声明 enum；非 Git 仓库的
  `workspace.git.*` 返回结构化结果；未知 evidence 和空 summary 复用返回明确合同错误；
  126/127 shell 结果带可操作原因；ZIP 权限恢复仅保留安全 `0644/0755`。
- **结构边界**：Kernel 的工具结果缓存与支撑类型拆到
  `agent/kernel/action_cache.py`、`agent/kernel/kernel_support.py`，`kernel.py` 回到既有
  3500 行上限内，未放宽架构 guard。

### 5.3 验收与证据边界

阶段实现、真实模型分数、成本、缓存、清理证明和提交状态只记录在对应审计文件与
`docs/audit/runtime-v3-closure-ledger.md`。设计合同只保留以下不可变要求：

- 调试轮、基础设施污染轮与有效确认轮必须分开登记；无效轮不得进入成绩。
- 已用于修复与确认的题目集合不能再次宣称为严格 unseen 泛化；严格 unseen 需要新冻结清单。
- 预算耗尽、provider failure 或 evaluator 拒绝必须如实保留，不通过放宽预算、修改 Evaluator
  权威或题目特判伪造成功。
- 修复必须落在通用 target binding、生命周期、上下文、预算或能力合同边界，并配失败先行回归。
