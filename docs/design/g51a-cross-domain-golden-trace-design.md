# G5.1A 跨领域 Golden Trace 与故障注入设计卡

状态：设计卡冻结，进入实现与验证。  
上游：`docs/design/r5.0-final-maturation-and-release-design.md`、`docs/design/h-m6-r1-golden-fault-gate.md`、
`docs/design/capability-result-test-matrix.md`。

## 1. 目标与边界

G5.1A 是 R5 离线门的第一段，不新增 Kernel 分支、领域 workflow、命令解析器或 live
endpoint。它把已有底层能力组合成可重复的跨领域执行证据，并验证失败/预算/清理/恢复
不会产生假成功。

本阶段只允许：

- fake/local provider、真实 Runtime V3 组件（AgentKernel、HarnessRegistry、DomainAgents、
  InProcessDelegationPort、EvidenceLedger、ToolRuntime、RuntimeV3RunManager、
  CompetitionHarness）与确定性 fixture；
- 本地离线执行；不调用真实外部模型、真实云账户或官方平台；
- 若发现真实实现 bug，先补 fail-first 回归再用最小修复闭合，不能用放松 oracle 的方式通过。

## 2. 场景与必测路径

### 2.1 Multi-Agent Web / Recon / OSINT

- Root `main_agent` 在 `assessment` + `lab` + `single_run` 下，通过同一 Kernel 委派
  `reconnaissance_analyst`、`web_security_analyst`、`osint_analyst`；
- 每个子 Agent 执行各自真实 capability handler，产出结构化 observation、artifact/evidence，
  共享 EvidenceLedger，root 验证三域证据后给出 truthful terminal；
- 断言 AgentTree 三角色、evidence/artifact 引用、report final、H6 steady-state cache≥90%、
  context sample coverage 完整、stable prefix 无漂移、memory/delegation gates 无违规；
- 同一 fixture 重放两次，比较规范化 trace signature 一致（status、actions、evidence、
  artifact、report/terminal，不含时间戳）。

### 2.2 Crypto / RE / Web 竞赛路径

- 使用 CompetitionHarness + ChallengeSessionManager + InProcessDelegationPort；
- root 委派 cryptography / reverse / web 三角色，官方 Evaluator 先 rejected 后 accepted；
- 断言官方反馈是唯一终态权威、answer/flag 仅在 accepted 后成立、bundle 不留 secret；
- 注入未知 Role 委派故障，确认表现为 unavailable/blocked 而不是静默成功，且不破坏后续合法
  委派和 final accepted；bundle trace 中 model/cache/evidence 归因可解释。

### 2.3 Live Assessment + Cleanup/Readback

- 使用 H5.2 的 live_context_policy、ToolRuntime、ApprovalGate、fixture capability；
- 模型先读取 baseline，再执行 mutation，Finish 时平台要求 cleanup；补偿 rollback 后同路径
  只读 readback 确认恢复，才允许成功终态；
- 故障注入：rollback 失败/不能恢复 baseline 时，平台必须保持 pending mutation 或阻止成功，
  不得把 HTTP/工具 200 当作清理验证；终态与观察必须诚实。

### 2.4 Sustained / Cancel / Recovery 既有 oracle 复用

G5.1A 不复制 H2.2/H2.3/H5.2 的底层故障单测，而是在统一 manifest 中要求以下既有退出
oracle 同批通过：

- `test_live_sustained_operation_golden_approval_cleanup_and_continuation`
- `test_parent_cancellation_is_propagated_to_child_agent_loop`
- `test_restart_never_replays_a_pending_mutating_tool`
- `test_reserved_run_is_reused_after_a_crash_before_start`

这样 live assessment、持续作业、取消传播、重启恢复与不重放 pending mutation 共享同一
套离线 trace 证据，不产生第二套编排实现。

## 3. 交付物

1. `tests/fixtures/runtime-v3/g51a-golden-traces.json`：离线场景 manifest，列出 scenario、
   domain、golden test 节点、fault test 节点和必须检查的结果类型。
2. `tests/unit/test_runtime_v3_r5_g51a_golden_traces.py`：新增跨领域组合 trace 与故障注入测试。
3. `tests/gates/runtime_v3_g51a_gate.py`：读取 manifest，要求所列节点真实执行且无 skip，
   绑定 clean commit/dirty 状态并输出 `netsec.runtime_v3_g51a_gate/1` 报告。
4. `docs/audit/g51a-golden-trace-audit.md`：记录实现、测试结果、Kali 同步/回读与诚实边界。

## 4. 退出条件（DoD）

- 四个场景族均被 manifest 覆盖，所有 golden 与 fault 节点在 clean commit 上 passed，
  任何 skip/missing/failed 都使 gate 失败；
- 跨领域 trace 证明同一 Kernel/Evidence/Judge/Report 链，无领域 workflow 或命令解析特判；
- 预算耗尽、未知 Role、Evaluator rejected、cleanup/readback 失败都有 truthful terminal；
- 新测试、gate、docs 和 Kali 回读同步；完整 R1/release gate 通过后更新 R5 台账。
