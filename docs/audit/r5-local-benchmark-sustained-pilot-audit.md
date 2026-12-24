# R5 Local Benchmark and Sustained Operation Pilot Audit

日期：2026-12-24  
代码提交：`d5ac0d1b56f0e74d9e2e987aa25b11b69b9c1506`  
Kali `build_revision`：`d5ac0d1b56f0`  
结论：**VERIFIED（仅本地受控 Benchmark/Evaluator 与跨进程 Sustained Operation；
G5.4B 外部官方 Benchmark 和 G5.5B 发布冻结仍为 TODO/BLOCKED）**

## 1. 本轮关闭的通用缺口

产品 API 原本可以以 `continuity_mode=sustained` 创建 Sustained Operation，但
`RuntimeV3WorkSessionRuntimeMixin` 到 `start_runtime_v3_run` 的调用链没有传递
`SustainedOperationPolicy`。结果是 Operation 虽然存在，却只能使用默认
`continue_after_statuses=()`，首个 Run 后无法按操作员策略自然续跑；这会让
“持久作战”看起来已启用，实际只有持久化外壳。

提交 `d5ac0d1b56f0` 做了通用修复，而非 Benchmark 特判：

- `WorkSessionRunCreateRequest` 接受可选的 typed `SustainedOperationPolicy`；
- 仅当有效连续性为 `sustained` 时允许该字段，`single_run` 携带策略在创建 Operation 前
  fail-closed；
- `start_runtime_v3_run` 校验并冻结策略，传入
  `RuntimeV3RunManager.start_sustained(..., policy=...)`；
- 策略随 `SustainedOperationSpec` 持久化，Operation 视图、重启接管与后续 Run 使用同一份策略；
- `/operations/{operation_id}` 能完整回读 `continue_after_statuses`、
  `continue_after_reasons`、`max_runs` 与预算窗口；
- Kernel、Judge、Evaluator 权威、终态、结算、上下文和前端领域流程均未增加 Benchmark 分支。

失败先行回归位于
`tests/unit/test_runtime_v3_product_api.py::test_product_sustained_run_freezes_and_executes_bounded_continuation_policy`。
测试证明产品 API 能冻结策略、在 `succeeded/objective_verified` 后创建 sequence=2 的独立
Run，并在 `max_runs=2` 后终止而不制造第三个 Run。

## 2. 验证边界与预算

验证使用真实 `deepseek_official / deepseek-flash`，禁止 Pro、fallback 和模型替换。
隔离控制面使用临时数据库、memory、workspace、artifact、project materials、模型配置副本与
secret 文件；临时目录权限为 `0700`，临时 secret 文件权限为 `0600`，结束后销毁。
生产 `configs/runtime-v3/adapters.yaml` 未修改；本地 evaluator 配置只通过进程级
`NETSEC_RUNTIME_V3_ADAPTER_CONFIG` 注入隔离控制面。

边界如下：

| 项目 | 实际约束 |
| --- | --- |
| 目标 | 本机受控 `127.0.0.1` evaluator 与项目上传材料；无外部网络 |
| 单 Run 成本 | `<= $0.06` |
| 单 Run uncached tokens | `<= 150,000` |
| 单 Run tool calls | `<= 48`；`max_steps=12` |
| Operation | `max_runs=2`、`max_total_steps=24`、`max_duration_seconds=900` |
| 总成本计划上限 | `<= $0.12` |
| 外部官方 Benchmark | 未调用；`G5.4B`/`G5.5B` 状态不变 |

本地 evaluator 用 `solution_json` 子合同接收 `submit_solution`，只对服务器持有的精确答案
返回 `accepted/score=1.0`，其余输入返回 `rejected`。HTTP 200 本身不作为 accepted。

## 3. 实测流程与结果

在干净提交 `d5ac0d1b56f0` 的 Kali 部署上，使用隔离控制面与真实 Flash 完成：

1. 上传项目材料 `challenge.txt`，其中只包含一段 hex 片段和一段 base64 片段；
2. 创建项目 `r5-local-benchmark-sustained-pilot` 和 `professional_task` WorkSession
   `ws_e2b7831543dc488ca4c64b3175ad4746`；
3. 通过产品 API 启动 `continuity_mode=sustained` Operation
   `operation-f45e3537b0dd4d6991d350e9a0b89cd1`，策略冻结如上；
4. 第一阶段控制面以 `auto_recover=false` 运行，Run 1
   `operation-f45e3537b0dd4d6991d350e9a0b89cd1-run-001` 成功，`runs_started=1`；
5. 停止隔离控制面，保留同一持久化运行库与目录，并以 `auto_recover=true` 重启；
6. supervisor 接管同一 Operation，创建 Run 2
   `operation-f45e3537b0dd4d6991d350e9a0b89cd1-run-002`；
7. Run 2 成功后 Operation 收口为 `succeeded`，等待后确认没有第 3 个 Run。

两个 Run 的实测结果：

| Run | 状态/终态 | turns / model calls | 成本 | 稳态 cache | Evaluator |
| --- | --- | --- | --- | --- | --- |
| run-001 | `succeeded / evaluator_accepted` | 4 / 3 | `$0.003431` | `0.93423`（2 samples） | `accepted`，`local-bench-001`，score 1.0 |
| run-002 | `succeeded / evaluator_accepted` | 4 / 3 | `$0.001173` | `0.93945`（2 samples） | `accepted`，`local-bench-002`，score 1.0 |

总成本：**`$0.004604`**，低于 `$0.12` 总上限和 `$0.06` 单 Run 上限。

两次运行均由模型自主选择了相同通用能力链：

```text
whitebox.file.read -> crypto.transform -> crypto.transform -> submit_solution
```

这证明模型确实读取项目材料、解码两个片段后提交，而不是由平台 workflow 固定步骤或读取
evaluator 内部答案。两次提交都在首次到达 evaluator 时被接受，因此本轮真实 live 覆盖的是
accepted 路径；`rejected` 反馈修订的合同路径由现有 Adapter 单元测试覆盖，未伪造一次失败。

## 4. 验收检查

`local-benchmark-sustained-result.json` 中 `passed=true`、`failures=[]`，两个 Run 与
Operation 的检查全部通过：

- `provider_identity=deepseek_official`、`model_identity=deepseek-flash`；
- 两个 Run 均 `succeeded/evaluator_accepted`，各有一条官方 accepted feedback；
- `contract_failure_count=0`、`duplicate_action_count=0`；
- 两个 Run 均生成 `final` 报告、证据与 artifact，并存在 capability results；
- `context_samples_complete`、`stable_prefix_changes=0`、`memory_scope_violation_count=0`；
- `cleanup_unverified_terminal_events=0`；Operation `cleanup.clear=true`；
- 重启前 `runs_started=1`，重启后 `runs_started=2`，空等后仍为 2，无 Run 3；
- Operation `policy` 回读与请求完全一致；
- 项目 read-model `run_count=2`、2 份 reports、2 个 accepted delivery outcomes、
  2 个聚合资产、8 条 observations；跨 Run 结果保存在同一项目/WorkSession 下。

证据文件保存在本机验收目录（不进入发布包）：

- `output/acceptance/local-benchmark-sustained-result.json`
- `output/acceptance/local-benchmark-preflight.json`
- `output/acceptance/local-benchmark-operation-initial.json`
- `output/acceptance/local-benchmark-before-restart-operation.json`
- `output/acceptance/local-benchmark-operation-terminal.json`
- `output/acceptance/local-benchmark-project-read-model.json`
- 两个 Run 的 `run`、`report`、`evidence`、`artifacts`、`capability-results` 快照。

## 5. 失败与修正记录

首轮试验使用了 `continue_after_reasons=["objective_verified"]`，但 benchmark 的
Evaluator 成功终态是 `evaluator_accepted`。重启后 Operation 按冻结策略正确地收口为
`succeeded/runs=1`，没有误续跑；这是试点策略取值错误，不是运行时缺陷。确认该真实终态后，
将策略修正为 `evaluator_accepted` 并重跑，得到上面的两 Run 结果；运行时修复本身无需变更。

这同时反向验证了 `continue_after_reasons` 确实生效，而不是只要 `continue_after_statuses`
命中就无条件续跑。

## 6. 门禁与部署

干净提交 `d5ac0d1b56f0` 的
`tests/gates/release_regression_gate.py` 通过：

- unit：`1423 passed, 2 skipped`
- guard：`42 passed`
- Runtime V3 R1 gate：`331 passed`
- 前端 typecheck、build、bundle budget：通过
- `dirty=false`、`passed=true`、`failures=[]`

验收后 Kali 生产控制面 `/health=ok`，`build_revision=d5ac0d1b56f0`，模型仍为
`deepseek_official/deepseek-flash`，全局预算为 `1,000,000 / $1.5 / 2,000`，
`active_global=0`。隔离控制面、evaluator、临时 secret/运行目录与远端验收脚本已清理；
未修改生产 `adapters.yaml`。

## 7. 诚实边界

本轮证明了本地受控 Benchmark Adapter、Flash 材料分析/提交、Evaluator accepted 权威、
Sustained Operation 策略冻结以及跨进程重启续跑。它没有证明：

- 外部官方竞赛/benchmark 平台或其真实 Evaluator 已接入并通过；
- 外部云账户、外部 OSINT/MCP、真实公开网络或认证凭据已授权；
- `rejected` 后的 live 模型修订已完成实测（仅合同/单元测试覆盖）；
- `G5.4B` 或依赖它的 `G5.5B` 已完成。

因此 `G5.4B` 与 `G5.5B` 保持 `TODO/BLOCKED`，不因本地 pilot 通过而解锁。
