# G5.1A 跨领域 Golden Trace 与故障注入审计（2026-12-22）

状态：**VERIFIED**。  
设计卡：`docs/design/g51a-cross-domain-golden-trace-design.md`。  
实现/测试提交：`34933ef3244081b78e5f2ecd534150efda4bc1d4`。

## 1. 收口结论

G5.1A 已按 R5.0 依赖图收口：四个跨领域离线场景族由统一 manifest 绑定，10 个
golden/fault 节点全部在 clean commit 上通过；没有新增 Kernel 分支、领域 workflow、
命令解析、Judge 特判或前端业务流。实现只增加离线 fixture、测试、门禁与审计文档。

## 2. 场景与验证结果

### 2.1 Multi-Agent Web / Recon / OSINT

- `test_g51a_multi_agent_web_recon_osint_trace_replays_deterministically`：
  `main_agent` 通过真实 `InProcessDelegationPort`/同一 `AgentKernel` 委派
  `reconnaissance_analyst`、`web_security_analyst`、`osint_analyst`，三角色分别执行
  真实 capability fixture、共享 EvidenceLedger 绑定 evidence/artifact，root 验证后成功终态；
  同 fixture 两次重放得到一致的规范化 trace signature。
- 同时断言 H6 steady-state cache 达到 >=90%、context missing samples=0、stable prefix
  无漂移、memory scope violations=0、无 failed harness gate。
- `test_g51a_delegation_budget_fault_is_truthful`：OSINT 子 Agent 耗尽有界步数预算后，
  delegation 结果必须为 `partial` 且携带 `budget_exhausted`，root 验证因缺少 OSINT evidence
  进入 `paused/verification_pending`，不产生虚假 final report。

### 2.2 Crypto / RE / Web Competition

- `test_g51a_competition_crypto_reverse_web_trace_handles_rejected_feedback`：
  `CompetitionHarness` 在同一次 Run 内委派 cryptography/reverse/web 三角色，官方 Evaluator
  先 rejected 后 accepted；最终 status/terminal reason/answer 只由官方 accepted 决定，
  bundle 中不出现 secret marker，H6 steady-state cache>=90%、context coverage 完整。
- `test_g51a_competition_unknown_role_fault_is_isolated`：未知 Role 被
  `delegation_policy_blocked` 明确拒绝，后续合法角色继续执行并最终 accepted；未知 Role
  不产生伪 AgentInstance，不污染最终官方反馈。

### 2.3 Live Assessment + Cleanup / Readback

- `test_g51a_live_assessment_trace_cleans_and_reads_back`：使用 H5.2 live policy，
  baseline read → authorized mutation → finish 触发 cleanup → compensating rollback →
  同路径只读 readback；只有 `mutation.started/readback/cleaned` 完整且无 pending mutation
  时才 succeeded/objective_verified。
- `test_g51a_live_cleanup_failure_blocks_success`：注入 rollback 失败；保留
  `fixture_error` 与 `cleanup_required` 观察，不产生 `mutation.cleaned`，pending mutation
  仍存在，Run 不得 succeeded。

### 2.4 Sustained / Cancel / Recovery 既有 oracle

统一 manifest 同时绑定并通过：

- `test_live_sustained_operation_golden_approval_cleanup_and_continuation`
- `test_reserved_run_is_reused_after_a_crash_before_start`
- `test_parent_cancellation_is_propagated_to_child_agent_loop`
- `test_restart_never_replays_a_pending_mutating_tool`

## 3. 门禁证据

### 3.1 G5.1A 专项门

```text
python tests/gates/runtime_v3_g51a_gate.py --output output/audit-g51a-gate.json
```

- clean commit `34933ef3244081b78e5f2ecd534150efda4bc1d4`
- `dirty=false`、`passed=true`、`failures=[]`
- pytest `10 passed, 0 failed, 0 skipped`
- 四个 scenario 族全部有 golden 与 fault 节点且全部 passed

### 3.2 完整离线发布门

```text
python tests/gates/release_regression_gate.py --output output/audit-g51a-release-gate.json
```

- 同一 clean commit `34933ef32`
- unit `1271 passed, 2 skipped`；guard `42 passed`；R1 gate `320 passed`；
  golden/fault `19/19`；frontend typecheck/build/全部合同通过；`failures=[]`

### 3.3 Kali 远端回读

Kali `/home/kali/netsec` 同步到 `34933ef32`（clean worktree），远端执行同一 G5.1A 门禁：
`dirty=false`、`passed=true`、`10 passed`、`failures=[]`。

## 4. 架构与诚实边界

- 实现只在 `tests/fixtures/runtime-v3`、`tests/unit`、`tests/gates` 与设计/审计文档范围内，
  未修改生产 Kernel/Harness/Policy/Judge/Evaluator/前端业务分支。
- 所有故障注入都返回到既有 AgentKernel 事件与 Evidence/Delegation 合同，没有任务专用
  workflow 或跳过验证的快捷路径。
- G5.1A 是纯离线 fake/local provider 验证，不调用真实模型、真实云账户或官方平台；
  真实模型与外部 live acceptance 仍属于后续 G5.4A/B/C，不在本审计中冒充完成。
- G5.1B、G5.2A/B、G5.3A/B、G5.4A/B/C、G5.5A/B 仍按 R5.0 路线保持未完成状态。

## 5. 进入 G5.3 前复核补记（2026-12-22）

- 复核修复提交 `cd62cba9664201a6403aa7efe7c75b30c5f47f74` 将多 Agent Web/Recon/OSINT
  golden trace 从 `CapabilityToolAdapter` 改为真实
  `ToolRuntimeAdapter -> ToolRuntime -> CapabilityRegistry`，实际经过 PolicyEngine/ScopeEnvelope、
  ArtifactStore 与平台 evidence 绑定；原有固定 evidence/artifact ID、重复 replay signature 和
  终态 oracle 保持不变。
- G5.1A gate 现在强制 manifest 的 `required_outcomes` 与四个 scenario 的必需域集合，缺失/漂移
  均 fail-closed；新增 gate 单测覆盖。
- clean commit `cd62cba96` 上本机与 Kali 同提交 G5.1A 均为 `10 passed, 0 failed, 0 skipped`、
  `dirty=false`、`failures=[]`。详细复核记录见
  `docs/audit/r5-g51-g52-recheck-2026-12-22.md`。
