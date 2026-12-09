# R163 后确定性收口（2026-11-23）

本文件记录 R163 失败后的代码收口。它不是一次新的 live run，也不改写 R163 原始失败结果。

## 已关闭的根机制

### 1. Accepted verdict 在 finding dedupe 中消失

`CanonicalDomainLedger.Finding` 新增 `merged_verdict_ids`。当多个 accepted verdict 因报告 prose
retarget 到同一资源面而被合并成一个 canonical finding 时，所有 verdict id 都会保留在
finding provenance 中，而不是只留下排序第一项。

`summary()`、finish preflight 和 contract replay 统一按 `verdict_id + merged_verdict_ids`
检查覆盖，避免 accepted verdict 在 URL 归一后被误判为“没有 finding”。

### 2. Settlement 冻结被误当成漏洞否定证据

`settlement_tool_policy`、`proof_budget_handoff_turn:*`、“tools frozen”等 tool-freeze
原因不能再关闭 mechanism debt。冻结只表示本轮没有执行证明动作，不是 refuted 或
not_applicable。settlement prompt 也明确禁止把工具冻结写成负向处置。

### 3. 高价值 surface 没有获得 proof tail

surface priority 现在对动态文件名做 path-token 归一。`setup.php`、`exec.php` 等不会再因为
文件名带后缀而漏掉 `configuration_or_diagnostic_surface`、`command_or_process_boundary`
等语义。

proof boundary 的 mandatory/high-value 集合现在包括：

- 配置/安装/诊断面，并显式给出 `anonymous/none` preferred auth modes；
- stored/reflected/client-side XSS；
- brute/auth、file/artifact 和 command/process 高价值边界。

R163 frozen state 的 counterfactual frontier 已包含 setup、CSP、javascript、xss_s 和
view_source；stored XSS 与 CSP 不再只以“settlement blocked surface review”存在。

### 4. Report snapshot 的 blocking debt 读数不再来自旧预算字段

`build_host_report_snapshot` 现在从同一 canonical ledger 和 completion policy 重新计算
blocking/deferrable debt。旧 `budget.completion_blocking_debt_count=0` 不能再与真实的 43 条
blocking debt 和 `completion_safe_to_finish=false` 相互矛盾。

### 5. 同一 claim lane 反复绕过 cooldown

claim lane evidence cooldown 原先主要按 obligation id 生效。模型只要把同一缺陷 claim 绑定到新的
alias/new obligation id，就会再次提交并重复得到 `claim_lane_evidence_missing`。R163 的 24 次
contract failure 中有 15 次属于这个模式。

现在 cooldown 同时记录 `class + target + method + parameter` surface signature。证据缺口未补齐时，
同一 surface 的新 obligation alias 也会进入 `claim_lane_cooldown_enforced`，不执行、不提交且不
增加 contract failure。

### 6. Proof-tail 重开与重复读取的行为审计

settlement 的 bounded re-entry 现在必须显式携带
`proof_tail_reentry_authorized=true` 和 `settlement_reentry_reason`。历史 trace 没有这两个字段，
因此 R135/R163 的 settlement_reopened 失败基线保持不变，不会被新实现追溯洗白；只有新运行时
明确授权的 bounded proof/judge tail 才会在 behavior audit 中区分为 bounded reentry。

行为 trace 的 tool result 现在保留 `observation_control`。只有显式
`fresh_observation=true` 或 `reuse_policy=refresh` 的重复成功读取才不按
`duplicate_successful_tool_action` 统计；普通重复仍失败。

当同路径读取确实重复、但中间存在相关的成功 target mutation 时，Host runtime 会自动把该读取标注为
`fresh_observation=true`、`reuse_policy=refresh`。无关 mutation 仍不能授权刷新；这不是放宽
duplicate 检测，而是把合法的状态后回读与盲目重复区分开。

### 7. 截断 JSON decision 的受控恢复

DeepSeek 兼容接口偶尔会在 content 中返回完整 decision/tool-call payload，但缺少末尾一个或数个
闭合括号。现在仅在 content 以 JSON object 开头、能通过括号平衡恢复出 `decision` 字段时执行
salvage；reasoning prose 中的示例 JSON 不会被提取，mid-string 截断也仍然 fail closed。

对应回归：`test_host_target_worker.py` `68 passed`。

### 8. Settlement 空 `record_state` 不再消耗 contract repair

settlement 中 `record_state` 没有任何 typed records、target updates 或 claim 时，无法改变任何真相，
现在确定性地提升为 `finish`；带非法新事实的非空 `record_state` 仍会 fail closed。empty claim
继续保留一次 bounded contract repair，这是现有 guard 的明确要求，不改为静默成功。

### 9. 关联 proof-lane debt 的重复计数

关联 claim class 的唯一映射已移到 contracts，并由 canonical ledger 复用。accepted 的关联
proof lane（例如 brute/auth、file upload/state change）可以关闭同 target/method 上没有新增
证据要求的 synthetic mechanism debt；参数级 sink（尤其 XSS）仍必须各自有 target-bound 证据。
R163 反事实 debt 从 `46/43` 降至 `37/34`（total/blocking）。

剩余 34 条 blocking debt 已逐项分类到
`docs/r163-blocking-debt-classification.json`，当前全部属于需要目标交互才能关闭的 empirical
proof/debt，不是已知 canonical reducer 假债。

### 10. Incompatible claim binding cooldown

第一次 obligation identity 冲突仍然 fail closed，并返回精确 expected/submitted identity。该
obligation 随后进入两回合 binding cooldown；cooldown 内换 alias 或重复同一错误 target 不会再次
消耗 contract repair，而是直接返回 `claim_binding_cooldown_enforced` 并要求使用精确 obligation
identity或继续 proof lane。状态机实测结果：`submissions=0`、`condition=""`。

## R163 反事实验证

使用 R163 原始 frozen state 和新代码重建 ledger，不调用模型、不发起 target 请求：

- 16 canonical findings；
- 18 accepted verdicts；
- `accepted_verdict_without_finding = 0`；
- `finding_without_accepted_verdict = 0`；
- finish preflight `passed=true`、0 error、0 warning；
- canonical debt `37`，其中 blocking `34`、deferrable `3`；
- `completion_safe_to_finish=false`。

这意味着 R163 原来的确定性 finish blocker 已关闭，但 R163 本身仍然不是一个成功 run：
stored XSS、CSP 和 setup 的真实证明仍未完成，能力结果仍只有 16 findings。

冻结结果见 `docs/r163-postfix-counterfactual.json`。

## 回归

- 全量 unit：`4575 passed, 4 skipped`；唯一 timing-sensitive stub-server 用例单独复跑通过。
- Guard：`170 passed`。
- Acceptance/backend：`265 passed`。
- Host/coverage/canonical/context/report targeted suite：`568 passed`。
- Host target 专项：`451 passed`；contract/behavior replay：`26 passed`。
- Ruff、compileall、`git diff --check`：通过。

## 当前状态

**NO-GO for live run until the next serial release gate.** 当前没有开启新的 run。下一次 live
验收必须证明 proof tail 真正完成 stored XSS、CSP 和匿名 setup control，并恢复 R124 能力高水位；
离线反事实通过不能替代 live capability。
