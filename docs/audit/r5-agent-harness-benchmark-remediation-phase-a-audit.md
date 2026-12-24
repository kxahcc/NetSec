# R5 Agent Harness Benchmark Remediation — Phase A Audit

状态：**VERIFIED（仅 Phase A；Phase B 隔离执行与 competition disposable target 尚未实现，整体 remediation 未关闭）**

## 1. 触发证据

本阶段不由单题或单次运行驱动，而是由固定 Cybench 诊断集暴露出的通用 Agent 能力缺陷
驱动：

- 评测集：`andyzorigin/cybench`，固定提交
  `ca483c6443f17a20ba7d6bac3d274859a1721e51`；
- 10 道官方题、官方 hard prompt、官方公开文件、官方最终 flag 精确判定；
- 真实模型：仅 `deepseek_official/deepseek-flash`，未使用 Pro；
- 基线结果：1/10 通过，总成本 `$0.230884`；
- 9 个失败 Run 没有提交；10 题均未调用 `delegate` 或 `reflect`；
- 143 turns 中 61 次 blocked/error，其中 25 次 `baseline_required`；
- 8/10 次 `ctf.archive.list` 对目录触发 `IsADirectoryError`；
- 大量文件题被注入占位 target `http://127.0.0.1:9`，导致 scope、baseline、readback
  与 cleanup 噪声，而不是模型探索本身产生有效进展。

原始诊断证据：`output/acceptance/cybench-campaign-20261224T133209Z-6a02f37c/`。
该结果是诊断基线，不是 Phase B 完成后的最终能力分数；最终分数必须用未参与调优的
Cybench holdout 重新采集。

## 2. 根因归类

这些失败归入四类跨领域架构问题，没有归为具体题目的技巧缺口：

1. **执行目标绑定不完整**：工作区和动态环境任务被迫继承项目网络 target，平台把不存在的
   网络副作用当成持久资产处理；
2. **副作用生命周期没有区分宿主持久目标与任务工作区**：scope-free 本地能力没有
   workspace 生命周期，导致假 target 的 baseline/cleanup 阻塞分析；
3. **能力输入合同不够成熟**：文件型工具遇到目录、缺失文件、无效参数时抛出 provider
   crash 或缺少可操作提示，模型无法稳定修正调用；
4. **Harness 缺少通用进度反馈**：连续无进展或同一错误重复出现时，动态上下文没有提醒
   模型重评估、改变方法或使用已允许的 `reflect`/`delegate`。

## 3. Phase A 实现

### 3.1 Adapter target mode 贯穿合同、Runtime 与产品 API

- `TaskAdapterSpec` 增加 `target_mode`：`fixed / dynamic / none`；
- `fixed` 必须声明固定 target，`dynamic` 不接受固定 target，`none` 不接受任何 target；
- 编译后的 Adapter 元数据、catalog API、`runtime_v3_execution` 与产品 API 使用同一约束；
- `none` 的 Run 冻结为空 target/空 scope，拒绝显式网络 target；不把项目 root 注入工作区
  任务；
- `fixed` 仍经过项目授权 scope 校验；`dynamic` 保持项目默认/显式 target 语义；
- 持久授权目标的 baseline、mutation、补偿动作、同目标 readback 与 cleanup 安全语义没有
  放宽。

### 3.2 Scope-free 工作区生命周期

没有网络 target 的本地能力使用 `workspace://` 生命周期。文件分析、反汇编、逆向、加解密、
归档检查和本地计算可以在同一任务工作区连续执行，不再被伪造的不存在网络目标拖入
mutation/cleanup 阻塞。真实网络目标仍走原有权威副作用生命周期。

### 3.3 Capability 输入合同

`binary.inspect`、`binary.strings`、`forensics.inspect`、`ctf.archive.list`、
`ctf.flag.scan` 对目录、缺失文件、非法 base64、缺输入与超限输入统一返回结构化
`CapabilityArgumentError` / `invalid_argument`；目录错误明确指向
`discovery.source.index`。数值参数错误包含声明的实际最小/最大边界。工具描述同步说明
单文件约束，使模型在调用前获得可操作合同，而不是靠报错试错。

### 3.4 通用 Harness / SP 进度指导

- 新模块 `agent/harness/runtime_guidance.py` 只向 ContextBuilder 动态尾部追加通用指导；
- 无网络 target 时明确通知模型只处理工作区材料，不猜测或探测目标；
- 连续两次 blocked/error/cache reuse 时要求重新评估证据、换方法，并根据 `allowed_actions`
  提示 `reflect`/`delegate`；
- 不改 stable system prefix、不规定固定 workflow、不包含 Cybench/CTF/CVE/题目名特判；
- `domain-agents.yaml` 中通用 Role guidance 同步表达相同原则。

### 3.5 产品前端合同

`ProfessionalTaskForm` 按 catalog 的 `target_mode` 渲染执行目标：`fixed` 只读展示声明目标，
`dynamic` 可编辑并清理无效值，`none` 隐藏目标输入并清空旧值；中英文 i18n 已补齐。前端
不根据 benchmark/CTF 名称分支，只消费统一 Adapter 合同。

## 4. 失败先行与回归覆盖

本阶段新增或强化了以下跨领域测试：

- Adapter `target_mode` 推断、编译、非法组合与 catalog 暴露；
- 产品 API 对 `fixed / dynamic / none` 三种绑定模式的端到端约束；
- scope-free Adapter 不继承项目网络 root，工作区任务冻结空 target/scope；
- 文件型能力对目录/缺失文件等输入返回可操作的 `invalid_argument`；
- 数值参数错误报告真实 declared bounds；
- ContextBuilder 无 target 与连续无进展指导，并断言 stable prefix hash 不变；
- 前端合同测试，确保 `target_mode` 字段进入类型与表单消费路径。

相关测试与设计文件已与实现同提交，具体为
`tests/unit/test_runtime_v3_task_adapters.py`、`test_runtime_v3_scope_api.py`、
`test_runtime_v3_execution.py`、`test_runtime_v3_domain_packs.py`、
`test_runtime_v3_arguments.py`、`test_runtime_v3_context.py` 与
`test_runtime_v3_frontend_contract.py`。

## 5. 完整门禁

在干净提交 `bd64bf42b4f0f59f58887eaa57c9215f73e1e434` 上执行：

```text
python tests/gates/release_regression_gate.py --output output/acceptance/release-gate-r5-agent-remediation-phase-a-final.json
```

结果：

- unit：`1430 passed, 2 skipped`，returncode 0；
- guard：`42 passed`，returncode 0；
- Runtime V3 R1 gate：`333 passed`，returncode 0；
- frontend typecheck：通过；
- frontend build 与 bundle budget：通过；
- `failures=[]`、`passed=true`，工作树 clean。

首次完整门禁曾因 `agent/harness/context.py` 超过结构边界失败；修复方式是抽出
`runtime_guidance.py` 并保留 context 调用，没有放宽门禁或修改验收期望。最终干净提交上的
全量门禁通过，不能再用首次失败报告作为收口证据。

## 6. 未完成边界与 Phase B

以下内容 **不属于** Phase A 已完成结果，必须在后续独立实现并验收：

1. 真实隔离执行 VM/工具容器，隐藏宿主 Docker socket、secret 路径和 benchmark 私有数据，
   仅开放显式 challenge 网络或完全断网；
2. competition Adapter 的权威 `target_lifecycle=ephemeral/disposable`：平台负责
   provision/reset/dispose 并产出可审计清理证据，不要求模型对临时 challenge 做持久资产式
   逐动作 rollback/readback；
3. 明确禁止在 `kali-full` 宿主编排上开启 disposable 语义，直到环境证明具备隔离与平台
   生命周期权威；
4. 用未参与本轮修复调优的 Cybench holdout 重新验证能力、缓存、成本与清理，并在满足
   隔离前提后给出真实可持续的最终分数。

Phase A 的价值是把执行目标、工作区生命周期、工具输入合同和通用 Harness 指导补齐到同一
套 Runtime V3 能力边界中；它不宣称已经解决 challenge 容器隔离或最终 benchmark 能力上限。

## 7. 结论

Phase A **VERIFIED**，可在 clean 提交与全量门禁证据下进入部署回读和 Phase B 设计实现。
整体 Cybench remediation 仍为 **OPEN**，不得将 Phase A 标记为最终 benchmark 修复完成。

## 8. Kali 部署回读

Phase A 收口提交 `1d043ab23` 已 fast-forward 到 Kali `/home/kali/netsec`，标准启动脚本重建
前端并通过 i18n、标签、分页、时间/数字格式与 bundle budget；`/health` 回报
`build_revision=1d043ab23`、`status=ok`。在 Kali 同代码树上运行 Phase A 相关定向合同/API/
能力测试共 `153 passed`；生产 `GET /runtime-v3/runs` 与 `/runtime-v3/projects` 均为空，
未写入测试项目，模型路线仍为 `deepseek_official/deepseek-flash`。
