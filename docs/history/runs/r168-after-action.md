# R168 clean acceptance run 事后审计（2026-11-24）

## 结论

R168 是用户授权的唯一一次 live acceptance run，没有补跑。真实 run 在第 5 回合失败，必须
保留为 **FAIL / NO-GO**，不能改写成成功。

- Engagement：`eng_r168_dvwa_20261124`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_2f625da04c8aa42e`
- Build：`8933997c119d`
- Kali 控制面：`10.134.86.80`（此前误写为 `192.168.78.129`，该判断作废）

## 冻结读数

- Host target state 停在 turn 5、`terminal_status=""`。
- run-agent task 已进入 `failed`，lease 已 released；外层 Host run 在冻结时仍是 `running`。
- 23 个 evidence refs、4 个 obligations、2 个 hypotheses。
- 1 个 accepted finding：匿名 GET `/config` 返回 Apache autoindex，泄露目录中的文件名和
  应用结构。
- 1 个 Judge `refuted` claim：`config.inc.php.bak` 确实暴露明文配置字段，但原报告额外声明
  了 MySQL 端口、可用数据库凭据和读写影响，证据不支持这些扩展结论。
- 1 个窄化 revision 已进入 `ready_for_claim`，但在失败发生前没有得到新的 Judge verdict。

失败事件为：

```text
terminal obligation state changed at persistence boundary:
obligation:hypothesis:claim_c453e3c169c68aff0c37 refuted -> not_attempted
```

## 根因

### 1. Judge terminal 与 Judge-owned 被混为一谈

`needs_evidence` 只能由 Judge/证明合同产生，但它是可继续证明的状态；`refuted`、
`inconclusive`、`not_attempted`、`accepted` 才是不可复活的历史终态。旧代码用一个
`_JUDGE_ONLY_OBLIGATION_STATUSES` 同时承担“谁可以写”和“写后是否不可变”，导致终态保护
和 revision 行为互相污染。

修复后拆为两个集合：Judge-owned 状态与 terminal 状态分离。surface dedup、claim revision
exhaustion、accepted revision supersession 和 terminal resubmission 都使用 terminal 集合判断
不可变性。

### 2. surface dedup 能改写终态 obligation

同一 surface 已有 accepted `/config` finding 后，`.bak` 的已 refuted obligation 被 dedup
分支改写为 `not_attempted`。持久化 guard 拒绝写入是正确行为；真正错误是 dedup writer 在
构造下一状态时违反终态不可变。

现在 dedup 只处理非 terminal obligation；terminal row 留到 terminal resubmission/revision
路径，不能原地复活。

### 3. recovered failed task 没有收敛 Host run

worker 已提交 failed turn，但随后的 HTTP 交换失败。恢复逻辑正确读到这条 terminal turn，
却直接返回 failed task summary，没有调用已有的 Host-run failure finalizer。结果是 task
failed、Host run running。

现在任何“已提交 failed turn”的 recovery 都会调用 Host-run failure finalizer；Host run 与
task 使用同一终态结果。已有终态 run 的 late callback 仍保持幂等，不会覆盖成功或取消结果。

### 4. 不完整补丁一度破坏 runtime clock

未提交的 SQLite timestamp 修复曾把 `_as_utc_datetime()` 插在 `_current_utc_time()` 的
`return now` 前，使正常路径返回 `None`。该问题在提交前已修正，并加入 naive SQLite
heartbeat 回归。这个事件说明修改不能以“聚焦测试已过”代替全量原路径回放；后续提交必须以
同包全量回归和 replay 为准。

## failure-first 回归

- `test_terminal_refutation_is_not_rewritten_by_surface_duplicate_dedup`
- `test_claim_revision_exhaustion_preserves_a_terminal_source_obligation`
- `test_claim_revision_feedback_does_not_revive_a_terminal_revision`
- `test_accepted_revision_does_not_rewrite_a_terminal_broad_source`
- `test_recovered_failed_host_turn_terminalizes_the_host_run`
- `test_a_sqlite_naive_heartbeat_does_not_break_the_expired_lease_sweep`

确定性合同回放新增：

- `terminal_obligation_dedup_immutability`
- `terminal_claim_revision_immutability`
- `recovered_failed_host_run_terminalization`

离线回放结果见 `docs/r168-deterministic-contract-replay.json`，当前为 12/12 passed。

## 状态边界

R168 的现状仍是 live FAIL，且冻结时 Host run 的外层 lifecycle 尚未正常收口。这个历史
数据库状态不应被人工改成成功；后续版本由上述 recovered-failure 回归保证不再产生新的
failed-task/running-run 分裂。

在该修复完成全量回归、exact package、Kali 同包检查和 release gate 之前，没有资格再启动
新的 live run。
