# R170 后七项根因收口（2026-11-25）

## 结论

代码提交 `0d2db5d63` 把 R170 暴露的七类问题收敛为可重放的合同。
R170 的历史 live 结果仍保持 **FAIL / NO-GO**，没有被追认；本轮没有启动新的 live run。

确定性合同回放：`23/23 passed`，见
`docs/r170-postfix-deterministic-replay.json`。

## 1. Proof 预算与 tools-freeze 收敛

R170 在 turn 108 冻结工具时仍有 35 条 canonical debt，但只用了 221/256 次工具。
现在 mandatory proof checkpoint 携带 `proof_deadline_turn`、剩余回合和
`deadline_phase`。进入最后 12.5% 的 critical window 后，如果模型选择的目标动作完全不触及
model-observed mandatory/recommended surface，平台不会执行该动作，并返回精确的合同反馈。

平台仍不选择漏洞类别或具体 payload；artifact/resource read、claim 和收尾仍然允许。模型
必须从已知 proof/coverage surface 中自行选择下一动作。

回归：

- `test_critical_proof_deadline_blocks_unrelated_target_action_only`
- `critical_mandatory_proof_deadline`

## 2. Mandatory proof 前置与去重

同一 endpoint + mechanism 的多种 reason 现在合并为一个 proof row，并附带统一的
`action_contract`：change、post_change_readback、rollback、readback、session、marker、
restoration 以及通用 change response 规则。deadline phase 在 50%、75%、87.5% 分档，
不会每回合改写缓存前缀。

回归：

- `test_mandatory_proof_rows_merge_reason_variants_for_one_mechanism`
- `test_mandatory_state_change_proof_suspends_generic_breadth_guidance`

## 3. State-change workflow 的事务语义

R170 的 stored-XSS POST 返回了 generic acknowledgement，不包含 marker，旧工具因此在
`change` 阶段失败，尽管独立的 `post_change_readback` 才是更强的 effect oracle。

现在：

- `change.assert_status` 可以作为 transport proof；
- 只有存在内容断言的 `post_change_readback` 或合法 effect probe 时，transport-only change 才能成立；
- rollback 和 post-rollback readback 仍必须有内容语义；
- “已拒绝”“登录页”或单纯 HTTP 200 仍不能成为状态变更证明。

回归：

- `test_state_change_workflow_uses_readback_when_change_body_is_generic`

## 4. Upload 父目录生命周期

上传事务现在从 post-change artifact URL 推导父目录，并在 rollback/cleanup 前执行一次
只读目录探测。只有响应中实际出现上传文件名时，才产生许可的
`directory-listing` typed fact；随后仍执行 rollback 和 same-path absence readback。

这会生成可编辑的 `info_disclosure` candidate，而不是在 cleanup 后看到空目录、再把能力
误判为不存在。

回归：

- `test_upload_workflow_probes_parent_directory_before_cleanup`
- `test_upload_parent_probe_becomes_info_disclosure_candidate`

## 5. Report Writer 单次生命周期

R170 第一次 writer 完成后，迟到的 `stage1.summary` 改变了 report content watermark，
导致第二个 writer。该事件是既有 handoff facts 的投影，不是新的安全事实。
`stage1.summary` 和 `stage1.prioritisation.recorded` 现在归入 report provenance 的
维护事件；真正的新 Host fact 仍会重开 writer。

回归：

- `test_late_stage1_projection_does_not_reopen_completed_writer`
- `test_agent_framework_plumbing_does_not_retrigger_report_writer`

## 6. Judge 缓存结构

Judge 现在维护一个 bounded append-only conversation：

- system/target context 与第一组 sealed catalog checkpoint 固定为缓存头；
- 每次成功 claim/verdict 追加在后续位置；
- 新 evidence catalog checkpoint 也按事实 ID 增量追加；
- 只有超过 24 条消息时才执行一次有界压缩。

另外，ready claims 会收到批提交 checkpoint，减少每个 isolated claim 单独启动 Judge。

回归：

- `test_judge_conversation_makes_each_successful_call_an_append_only_extension`
- `judge_append_only_conversation`

真实 cache hit 仍必须由下一次 live trace 认证；本次没有用离线结果代替 provider 缓存指标。

## 7. 验收 floor 与覆盖收敛

DVWA scorecard 不再硬编码 21 个 findings。21 是 R170 accepted verdict 数，其中一个
canonical finding 合法合并两个 alias；实际 unique finding 是 20。finding floor 现在读取
`docs/release-capability-baseline.json` 的唯一 policy 值。

critical coverage window 现在同时保护 mandatory proof 和 recommended coverage surfaces。
无关的新目标动作会被拒绝；目标无关的证据读取不受影响。

回归：

- `test_dvwa_finding_floor_matches_release_capability_baseline`
- `acceptance_floor_single_source`

## Historical replay 边界

R170 frozen trace 继续显示原始 20 findings、core `6/6`、35 debt、83.15% cache、15 次
contract failure 和两次 Report Writer completion。完整 trace 回放不能被用来改写历史；
本轮新增的是当前代码的 deterministic replay 和 fail-first 合同。

## 当前发布状态

- closure ledger blocking entries：0。
- R170 六个原 open entries 和两个新增 cache/coverage entries：closed_by_replay。
- empirical pending：仍需下一次获授权的 live run 验证 CSRF、upload-directory、cache 和
  自然终态。
- 在 exact package、same-package tests、full unit/guard、release gate 全部通过前，不部署、
  不起 run。
