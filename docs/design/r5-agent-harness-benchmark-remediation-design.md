# R5 Benchmark-Driven Agent Harness Remediation

状态：**Phase A 已实现并通过 clean 全量门禁（VERIFIED）；Phase B（隔离执行环境与 competition disposable target）待继续实现。整体 remediation 仍 OPEN。**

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

Phase B 在本阶段完成后继续，必须作为独立架构能力实现：

- 在真实隔离的工具容器/VM 中运行本地任务，隐藏宿主 Docker socket、secret 路径和
  benchmark 私有数据；网络只开放显式 challenge 网络或完全关闭；
- 为 competition adapter 引入 `target_lifecycle=ephemeral` 的权威生命周期；
  target 由平台 provision/reset/dispose 并产生可审计清理证据，不要求模型像持久资产一样
  逐动作回滚；
- 只有声明并验证了隔离和 lifecycle 的执行环境可以使用 ephemeral semantic，禁止在
  `kali-full` 宿主编排上开启。

Phase B 完成前，本轮不把 web/pwn 的 baseline/cleanup 阻塞伪装成模型能力失败。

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
Phase B 必须在真实隔离执行环境与 competition disposable target 生命周期具备后继续；最终
能力分数必须用未参与调优的 Cybench holdout 重新采集，Phase A 不冒充整体 remediation 完成。
