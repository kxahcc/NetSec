# R169 clean acceptance run 事后审计（2026-11-24）

## 结论

R169 是用户授权的唯一一次 clean acceptance run，没有补跑。结果必须冻结为
**FAIL / NO-GO**。

- Engagement：`eng_r169_dvwa_20261124`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_70f76cbf7d3bcf74`
- Build：`f2063cdd1d8e6e5bcbe6230d68f3a4c08337cb69`
- Exact package SHA256：`5a15341e43fbe80114cb58e81a3902aa696c54ce2d4d94bcd7baad55662027e2`
- 模型：`deepseek_official / deepseek-flash`

Host target state 在 turn 115 自然进入 `terminal_status=finished`，但 worker 同时判定
`budget_exhausted / unresolved_work_at_settlement_end`。完成回调随后被持久化合同拒绝，
因此外层 HostRun 仍是 `running`，Report Writer 没有作为独立任务完成。并发出的
`rpt_850a8b1f98313394` 是可读的 live summary/fallback report，不是成功终态报告链。

## 结果读数

- 12 confirmed findings、0 duplicate、6 classes、17 verdicts。
- core recall `5/6 = 83.33%`；extended recall `3/8 = 37.5%`。
- evidence binding `100%`；surface observation misclassification `0`。
- endpoint coverage `84.09%`；input coverage `16.67%`；canonical coverage debt 28。
- 115 Host turns、126 Host model calls、167 tool calls。
- Host cache `76.51%`；prompt token median `60,200`；0 compactions。
- Acceptance scorecard `0.6531 / FAIL`。
- 28 contract-failure readings、9 model contract failures、6 decision loop breakers、
  2 duplicate successful tool actions、2 invalid tool arguments。

命中的固定能力：command injection、SQLi、reflected XSS、file inclusion、setup exposure、
stored XSS、weak session、uploads directory。

仍缺失：file upload（core）、CSRF、brute force、CSP bypass、users directory、authenticated
phpinfo。

## 确定性阻断 1：heartbeat 时间类型错误

运行期间共有 **856 次** run-agent heartbeat 返回 HTTP 500：

```text
services/api/netsec_control_plane/execution_authority.py:425
TypeError: can't compare offset-naive and offset-aware datetimes
```

`task.lease.expires_at` 从 SQLite 读出为 naive UTC，代码直接与
`datetime.now(timezone.utc)` 比较。前一轮只修了 lease sweep，没有覆盖
`execution_authority.heartbeat`，说明 SQLite time normalization 仍未收敛成单一入口。
这不是单次运行噪声；每次从持久化租约 heartbeat 都会触发。

## 确定性阻断 2：终态提交顺序分裂

离线复现使用 R169 冻结 state 和 worker 最终状态 `budget_exhausted`：

```text
persisted_terminal finished turn 115
reconciled_terminal budget_exhausted turn 115
ContractViolation: terminal host target state is immutable:
finished@115 -> budget_exhausted@115
```

`target-loop:complete` 共出现 3 次 400（含 R168 一次）。R169 的两次来自同一个合同冲突：
Host finish 节点先把 `finished` checkpoint 持久化；worker 在最终 settlement 审计后得出
`budget_exhausted / unresolved_work_at_settlement_end`；completion callback 再尝试把同一
revision 的终态降级。persistence guard 拒绝终态改写本身是正确的，错误在于两个组件先后
决定终态。

正确修复方向不是放宽终态 immutable guard，而是让 finish 节点与 worker settlement audit
共享一次不可分割的 terminal decision：先完成 open obligation/coverage 审计，再写唯一终态，
随后 completion 只允许幂等重放同一终态。

## 能力与效率

R169 保留了高价值能力：command injection、SQLi、reflected/stored XSS、file inclusion、
setup、weak session 和 uploads directory 均有证据。`/config`、`config.inc.php.bak`、
`config.inc.php.dist`、`config.inc.php` 也产生了独立 info-disclosure findings，因此外部
DVWA oracle 将其中四条列为 unscored。

但结果仍相对 R124/R145 回退：12 对 20、core 5/6 对 6/6、extended 3/8 对 6/8 或 7/8。
weighted capability、behavior-strict、scorecard 和 capability high-watermark 均失败。

## 冻结产物

- `docs/r169-acceptance-scorecard.json`
- `docs/r169-acceptance-scorecard.md`
- `docs/r169-dvwa-oracle.json`
- `docs/r169-capability-gate.json`
- `docs/r169-contract-replay.json`
- `docs/r169-maturity-gate.json`
- `docs/r169-release-gate.json`
- `docs/r169-host-contract-trace.json.gz`
- `docs/r169-behavior-trace.json.gz`

R169 没有被改写为成功，也没有启动补跑。下一次 live run 之前，必须先关闭 heartbeat
time normalization 和 single terminal-decision 两项阻断，并重新通过全量、同包与 release
gate。

## 运行后确定性修复（commit `7c7501ec9`）

两项阻断已在代码层关闭，并加入 fail-first 与 deterministic replay：

- `agent_runtime.as_utc_datetime` 现在是租约时间比较的统一入口；
  `execution_authority.heartbeat`、lease acquisition、stale-lease projection 和 sweep
  都经过同一归一化。
- `_finish_node` 在写 checkpoint 前执行 finished-state consistency guard。truthful partial
  settlement 直接以 `budget_exhausted` 持久化，completion 回调只能幂等重放同一终态。

新增 replay：

- `persisted_naive_lease_heartbeat`
- `single_terminal_decision_checkpoint`

`docs/r169-deterministic-contract-replay.json` 当前为 14/14 passed。R169 live 结果仍保持
FAIL，本次修复不追认该轮为成功。

## 为什么这两项修复不会自动恢复 20 findings 和 90% cache

R169 与 R124 的预算使用并不存在“回合太少”：

| 指标 | R124 | R169 |
|---|---:|---:|
| confirmed findings | 20 | 12 |
| Host turns | 117 | 115 |
| Host model calls | 148 | 126 |
| tool calls | 198 | 167 |
| cache hit | 89.82% | 76.51% |

能力差异来自回合构成，而不是终态 bug 自动造成的数量损失：

- R124 有 19 次 `http_state_change_workflow`（13 成功）、19 次 `browser_verify`、
  124 次 `curl_http_probe` 和 33 次 `resource_read`。
- R169 只有 9 次 state workflow（2 成功、6 失败）、8 次 browser、83 次 curl 和 56 次
  resource read；同时有 21 次 claim-lane repair、15 次 obligation alias resolve、6 次
  decision loop breaker。更多回合花在读取、别名重绑、合同修复和 coverage triage，而不是
  状态变更/browser proof。
- R169 的 upload 事务曾产生 `upload_transaction_cleanup_unresolved`，但最终没有形成
  accepted file-upload finding；CSRF、brute force、CSP、users directory 和 phpinfo 也没有
  达到可提交的 proof contract。这些是 capability/proof-plan 问题，不是 heartbeat 或终态
  checkpoint 修复能自动解决的。

Cache 也不是简单由 transcript 越小越好决定。R169 把常规 prompt 从 R124 的中位数
115,798 降到 60,200，但动态 workboard、coverage triage、claim repair 和 action feedback
仍逐回合变化；固定 system/tool schema 可以命中，新增的 volatile tail 不能命中。结果总
prompt 缩小后，不可缓存的动态部分占比反而更高，cache 从 89.82% 降到 76.51%。下一步应
稳定工作板前缀、减少重复 action/coverage 文本，而不是继续降低 context watermark。

因此能力恢复需要独立的能力工程 workstream：修复 state workflow 合同、让 proof plan 直接
消费已有证据缺口、压缩 coverage triage 噪声、稳定上下文前缀，并用 R124/R145 replay 与
external oracle 验证 20-finding floor。R169 终态与时间修复不能替代这部分。

## R169 后能力与 cache 结构修复（commit `5cd277c6d`）

R169 冻结 state 暴露了四个可离线关闭的结构性问题：

- refuted overclaim 曾消费共享 evidence refs，使含有 `upload_acceptance`、
  `upload_readback`、`upload_cleanup_verified` 的 upload opportunity 从 open frontier 消失。
  现在只有 accepted/closed claim 才消费机会；重放 R169 state 后 upload opportunity 重新出现，
  并生成可编辑的 `file_upload` claim draft。
- provider history 每跨过 32 条消息就重写 earlier chunks。R169 cache replay 记录 14 次
  middle-changed、2 次 head-changed，合计约 1.34M wasted prompt chars。现在普通回合保持
  append-only，只有接近 context ceiling 时才执行 exceptional compaction。
- 重复 `artifacts/` 前缀和 run-id 的 `-`/`_` 差异导致精确 artifact read 失败。现在在受控
  artifact roots 内按唯一 run identity 解析。
- state workflow 的恢复身份曾包含轮换的 `user_token`/CSRF token。现在只归一化已知动态 token，
  status 和其它响应内容仍必须一致。

新增 deterministic replay 后为 `18/18 passed`。R169 final state 重放的 open frontier 从
3 项变为 5 项，并恢复 file-upload candidate。以上是离线结构恢复，不表示已经取得新的 live
能力高水位。

机器可读反事实读数见 `docs/r169-postfix-counterfactual.json`。
