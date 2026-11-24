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
