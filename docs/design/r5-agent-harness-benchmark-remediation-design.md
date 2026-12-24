# R5 Benchmark-Driven Agent Harness Remediation

状态：**Phase A、Phase B 已实现并通过 clean 全量门禁、Kali 真实 Docker 隔离实测与审计（VERIFIED）；未参与调优的最终 Cybench holdout 尚未采集，整体 remediation 仍 OPEN。**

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
最终能力分数仍必须用未参与调优的 Cybench holdout 重新采集，整体 remediation 保持 OPEN。
