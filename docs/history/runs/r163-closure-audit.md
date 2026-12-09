# R163 后全面收口审计（2026-11-24）

## 结论

当前代码层已知确定性回退已经全部列入并关闭；R163 frozen state 的 canonical finish blocker 已清零。
但 R163 仍有 34 条 blocking empirical debt，且新实现的 live 行为、成本与能力结果尚未认证。

因此当前状态是：**代码层通过，live-run GO 仍为 NO-GO，直到 exact package/Kali preflight 完成。**

## 代码层闭合矩阵

| 类别 | 状态 | 证据 |
|---|---|---|
| accepted verdict → finding alias | CLOSED | `merged_verdict_ids`；R163 orphan verdict `2 → 0` |
| settlement freeze 被当成负向证据 | CLOSED | tool-freeze narrowing 不再消债 |
| claim lane alias 重交 | CLOSED | surface signature cooldown；R163 15/24 contract failure 路径关闭 |
| incompatible claim binding 重交 | CLOSED | exact identity fail closed + binding cooldown |
| empty settlement record_state | CLOSED | 自动 truthful finish |
| truncated provider JSON | CLOSED | 括号栈恢复，mid-string/prose 仍 fail closed |
| duplicate reads | CLOSED | 相关 mutation 后显式 refresh；盲目重复仍失败 |
| report snapshot debt readings | CLOSED | 从 canonical ledger/policy 重算 |
| related proof-lane debt | CLOSED | contracts 唯一关联映射；不关闭参数级 XSS |
| R163 synthetic/false debt | CLOSED | debt `46/43 → 37/34` total/blocking |

## R163 反事实

- 16 canonical findings。
- 18 accepted verdicts。
- accepted verdict without finding：`0`。
- finding without accepted verdict：`0`。
- finish preflight：`passed=true`，0 error，0 warning。
- canonical debt：`37`，其中 blocking `34`、deferrable `3`。
- `completion_safe_to_finish=false`。

剩余 34 条 blocking debt 已逐项冻结在
`docs/r163-blocking-debt-classification.json`。它们属于目标交互事实，不能用 reducer 修改代替。

## 回归门

- 全量 unit：`4577 passed, 4 skipped`。
- Guard：`170 passed`。
- Acceptance/backend：`265 passed`。
- Host/ledger/coverage/contracts：`552 passed`。
- Host target/worker/replay：`545 passed`。
- Ruff、compileall、diff-check：通过。
- Web typecheck/build/i18n/run-vocabulary/bundle budget：通过。

## 仍然存在的风险

- setup、stored XSS、CSP 的真实 proof 尚未完成。
- 16→20 findings 能力恢复尚未由 live run 证明。
- prompt median、cache、turn/call、contract failure 的新基线尚未测量。
- API、未知认证流和 DVWA 以外目标仍未覆盖。
- exact package 尚未针对当前 commit 生成、部署和 strict-clean 验证。

## 启动前最后步骤

1. 生成 current-commit exact package。
2. Kali strict-clean verification。
3. 同包 Host/tool/replay/oracle/scorecard 回归。
4. 服务 health 绑定 current commit，dirty=false，worker idle，active runs/leases=0。
5. provider/tooling/DVWA preflight。

以上全部通过后，才具备下一次单一 clean acceptance run 的资格。
