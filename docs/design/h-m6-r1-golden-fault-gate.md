# H6.2 R1 Golden Trace / Fault Injection 汇总与离线门禁

状态：VERIFIED（R290 收口提交 `c079bd10e534924e105d88803afba8f01b242950` 上 R1 gate
`323 passed / 0 skipped / 19 golden-fault passed`，T3 unit `4055 passed`、guard `187 passed`、
replay `87/87`、frontend typecheck/build 通过；执行证据见 R290，原始 R289 证据保留）。

权威输入：`r0-implementation-roadmap.md`、H-M1..H-M6 模块设计、`capability-result-test-matrix.md`
和 `docs/runtime-v3-contracts/08-testing-and-release-gates.md`。

## 1. 目的

H6.2 不新增运行时分支或产品逻辑，而是把 H1.1–H6.1 的实现证据汇总为机械可执行的 R1 门，防止出现
“某阶段测试文件存在，但后续核心改动没有自动选中它”或“golden/fault 节点被跳过、改名、缺失但仍显示
pass”的假收口。

R1 门只允许离线执行。live/官方平台 validation 继续属于 T5，必须在 R1 离线门通过并获得显式授权后
单独进行。

## 2. 单一清单：`tests/fixtures/runtime-v3/r1-gate.json`

清单 schema 为 `netsec.runtime_v3_r1_gate_manifest/1`，`mode=offline_only`，包含：

- `phases`：H1.1、H1.2、H1.3、H2.1、H2.2、H2.3、H3.1、H3.2、H4.1、H4.2、H5.1、H5.2、H6.1、H6.2
  各自必须执行的测试文件；
- `crosscutting_tests`：fake-provider E2E vertical slice、contracts、event store、evidence ledger、
  recovery、architecture/plan/requirement-ledger 合同；
- `golden_fault_tests`：必须真实出现且通过的代表性 golden/fault 测试节点，覆盖并发、清理/readback、
  pending action 恢复、缓存回放、memory 隔离、竞赛 feedback、live sustained 和 H6 指标/recovery。

清单只引用 `tests/unit/test_runtime_v3_*` 离线测试，不携带 live endpoint、模型密钥、benchmark 特判或
任务专用配置。

## 3. `tests/gates/runtime_v3_r1_gate.py`

门脚本执行一个明确的离线步骤：

1. 从清单展开去重后的 required tests；
2. 在 clean `HEAD` 上运行一次 `pytest -q --tb=short --junitxml=...`；
3. 解析 JUnit XML，要求存在真实 passed；任何 failed/error/skipped 都令门失败，required suite
   不允许用 skip 伪装通过；
4. 对每个 `golden_fault_tests` 节点验证其确实运行且状态为 passed；missing、failed、skipped 都失败；
5. 记录 start/end commit 与 dirty 状态；工作区 dirty、commit 变化、清单/运行集合不一致均 fail-closed；
6. 输出 `netsec.runtime_v3_r1_gate/1` 报告，包含 commit、phase→tests、总计、逐 golden/fault 节点
   状态与 failures。

`tests/gates/runtime_v3_fast_gate.py` 的 Runtime V3 核心规则必须选中清单里的全部 required tests；
`tests/unit/test_runtime_v3_r1_gate.py` 机械核对文件存在、golden/fault 函数存在、phase 完整性和
fast-gate 选择覆盖。新增 R1 测试时必须更新清单，不能只把测试留在目录中。

## 4. Golden / Fault 覆盖（摘要）

| 阶段 | 代表性场景 | 验收目的 |
| --- | --- | --- |
| H2 | parent/child events、同一 Run 共享 HTTP/Browser/Shell 会话与不同 Run 隔离、纯本地只读并发、委派 completed/partial 边界、same-target mutation lock | 父子协作连续性、并发、租约、清理/readback 与禁止副作用重放 |
| H2.3 | reserved run crash reuse、unverified mutation blocks continuation | Durable Run / Sustained Operation 恢复与终态诚实 |
| H4.1 | provider-native replay、stable prefix、steady cache ≥90%、compaction/restart | 追加历史、缓存稳定和压缩恢复 |
| H4.2 | competition cross-run memory 默认关闭、parent/child private working memory | 记忆隔离与可信提升边界 |
| H5.1 | multi-Role competition golden、rejected feedback、pending session restart | 官方 evaluator 反馈闭环与可恢复结果 |
| H5.2 | live sustained approval/cleanup/continuation/restart | 冻结 RoE policy、操作员审批、清理与续 Run |
| H6.1 | real Kernel cache/context/active-tool samples、missing telemetry、recovery replay detector | 指标真实性、缺测语义与门禁回归 |

## 5. T3 全量离线门

R1 边界除上述聚焦 R1 门外还必须运行 T3：

```text
python tests/gates/runtime_v3_fast_gate.py --full
→ tests/gates/release_regression_gate.py
  → tests/unit
  → tests/guard
  → tests/gates/runtime_v3_r1_gate.py
  → apps/web typecheck + build
```

`release_regression_gate.py` 在 clean commit 上执行并绑定 commit/dirty、unit/guard 计数、Runtime V3 R1
golden/fault 用例数、frontend typecheck/build 和冻结 baseline；任何未决失败都进入 R290，不能以“单测通过”代替
阶段门，也不能用 live run 调试失败。

## 6. 退出条件

H6.2 只有在下列条件全部满足后才可标记 `VERIFIED`，进而将 R1 标记为完成：

1. `tests/gates/runtime_v3_r1_gate.py` 在 clean commit 上 `passed=true`，所有 golden/fault 节点为 passed；
2. `tests/gates/runtime_v3_fast_gate.py --full`（`release_regression_gate.py`）在 clean commit 上通过；
3. 无未登记失败；若存在失败，必须写明 root cause、影响和阻断关系，且 R1 不能关闭；
4. 未启动 live run，未修改 guard 期望来迎合实现；
5. 路线图、能力矩阵与成熟度台账记录精确 commit、测试计数和未决项（如有）。
