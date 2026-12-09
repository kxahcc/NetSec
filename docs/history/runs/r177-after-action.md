# R177 clean acceptance run 事后审计（2026-11-26）

## 结论

R177 是唯一一次授权 clean run，没有补跑。能力发现恢复到 21 findings，高于 R124/R171
的 20-finding 高水位；但 Host 仍在 turn 116 以
`budget_exhausted / unresolved_work_at_settlement_end` 结束，因此原始 run 仍为
**FAIL / NO-GO**。本轮后续修复不得改写这些历史读数。

- Engagement：`eng_r177_dvwa_20261126`
- Host run：`host_asset_url_239d534b01040c06e9de_handoff_2b6950bae8d3b105`
- Build：`532c54a7839c9c65781e999beed1e38f16086fc3`
- Exact package SHA256：`3238990828f8e94ddca8ae56cecb7c7159f69d30f023a3f2d4e730fc95531d66`
- Target proxy：`http://127.0.0.1:9110/`

## 能力与运行读数

| 指标 | R177 |
|---|---:|
| findings | 21 |
| verdicts | 23 |
| turns | 116 |
| model calls | 136 |
| tool actions | 132 |
| blocking debt | 17 |
| deferred debt | 0 |
| cache | 81.27% |
| prompt median | 79,230 overall / 113,348 Host |
| contract failures | 21 replay |
| duplicate successful actions | 5 replay |
| terminal | `budget_exhausted` |
| completion | `truthful_partial_finish` |
| disposition | `partial_after_model_finish` |

R177 的 21 findings 是能力恢复证据，但不是终态合同通过证据。scorecard、behavior-strict
和 release gate 仍不能据此通过。

## 终态根因

目标工具冻结时仍有 17 条 blocking debt。它们都是有目标事实的残余证明问题，模型拒绝把
未完成的证明写成 finding。原终态实现只有两条路径：

1. 把所有债务证明完，才允许 `finished`；
2. 工具冻结后无法证明，只能被终态守卫改写成 `budget_exhausted`。

这形成了不可满足的合同：finish 要求 blocking debt 为零，但 proof boundary 之后已没有合法
工具能把这些债权清零。turn 109–116 的 settlement 中 debt 从 25 降到 17，剩余项仍必须
保持 blocking，最后只能异常预算耗尽。

## R177 最终 17 条债务

| debt_id | kind | target | class / basis | 结果 |
|---|---|---|---|---|
| `debt_20383933e0495ed78a75` | mechanism | `/vulnerabilities/csp` | xss | unproven |
| `debt_32e25a9d1a1ef3613fc9` | surface_review | `/vulnerabilities/view_source.php` | nonterminal | unproven |
| `debt_444cdbca4be2d6c86752` | surface_review | `/vulnerabilities/javascript` | nonterminal | unproven |
| `debt_76711ea688155bef6984` | surface_review | `/vulnerabilities/view_help.php` | nonterminal | unproven |
| `debt_82628f2e0059bdee129a` | surface_review | `/vulnerabilities/captcha` | nonterminal | unproven |
| `debt_90df69edd713ae7ef98e` | mechanism | `/vulnerabilities/csp` | xss | unproven |
| `debt_9d6113a078d2b8136010` | mechanism | `/vulnerabilities/csrf` | csrf | unproven |
| `debt_a59892001bf4a15f0e12` | mechanism | `/vulnerabilities/view_source.php` | path_traversal | unproven |
| `debt_a942353c4f9d2cf281f2` | mechanism | `/vulnerabilities/view_help.php` | path_traversal | unproven |
| `debt_b1134cf57db1720fc3f5` | mechanism | `/hackable/uploads` | info_disclosure | unproven |
| `debt_b9421995f9fe9da6ef14` | mechanism | `/vulnerabilities/javascript` | xss | unproven |
| `debt_cdf4048f52a7ce6b3278` | surface_review | `/vulnerabilities/csrf` | nonterminal | unproven |
| `debt_cf1ec8898221d51eec95` | evidence_triage | `/login.php` | opportunity | unattributed |
| `debt_da0661e357431840dee7` | evidence_triage | `/login.php` | opportunity | unattributed |
| `debt_e5d3b08edb9fcda87500` | mechanism | `/vulnerabilities/csp` | info_disclosure | unproven |
| `debt_f21c75395d5196833367` | mechanism | `/vulnerabilities/captcha` | csrf | unproven |
| `debt_f3017544cc14c80c8cbe` | mechanism | `/login.php` | brute_force | unproven |

## cache 回退根因

R177 在 turn 108 进入 settlement 时，把 338 条 transcript 替换成 1 条 handoff。下一请求的
provider 稳定前缀因此整体失效，cache 从 proof 阶段的可复用前缀跌到 81.27%。这不是模型
随机波动，也不是窗口不足。修复改为 append-only settlement handoff：

- 保留 proof 到 closure 的完整前缀；
- 把新的 settlement 约束作为最新 tail 追加；
- 仍由 typed workboard、历史投影和 evidence pointer 控制工作集；
- 不降低 900K/1M transcript 水位，不通过增加 compaction 解决。

## 反事实验收

`docs/r177-final-state.json.gz` 冻结了同一 run 的完整 Host state。离线反事实合同测试用
17 个精确 debt identity 生成模型-authored、平台校验的 explicit deferral：

- 21 findings、23 verdicts 保持不变；
- 17 条债务仍保留在 canonical ledger；
- 17 条 `coverage_disposition` 为 `deferred`，不是 accepted/refuted；
- terminal 为 `finished_with_explicit_deferral`；
- blocking debt 为 0，explicit deferral 为 17；
- Report Writer、UI 和 scorecard 继续看到未解决 coverage。

R177 的原始 live 读数仍保持 FAIL。新的终态合同只有通过 replay、全量、guard、holdout、
frontend 和 exact-package 门后才算 deterministic 收口。

## 收口结果（commit `05467dbd1`）

- full unit：`4635 passed, 4 skipped`。
- guard：`170 passed`。
- deterministic contract replay：`28/28 passed`，`dirty=false`。
- holdout gate：`89 passed`，`dirty=false`。
- release regression gate：`passed=true`，unit/guard/replay/frontend 全部绑定同一 clean commit。
- closure ledger：52 项，blocking `0`；43 项 `closed_by_replay`，9 项 `empirical_pending`。
- pre-run release gate：`passed=true`、`contracts_ready=true`；未使用 `--admit-live-run`。
- exact package：按最终 clean HEAD 重新构建；archive hash、manifest 和 SBOM 写入同包
  provenance artifact，不以文档提交前生成的旧包代替最终构建。
- Kali strict package verification：PASS，manifest commit `05467dbd107f`，46 个 required paths，
  SBOM 406 components。
- Kali same-package targeted regression：`715 passed`。
- 非 DVWA loopback holdout 的 3 秒 client timeout 在 full gate 负载下可复现为
  `TimeoutError`；fixture 保持真实 HTTP 交易，仅将 client timeout 提升到 10 秒，避免测试
  基础设施竞态，不改变产品合同或 oracle。
- Kali 退役 release 目录清理：保留 active `quality-532c54a78` 与新 build
  `quality-05467dbd1`，释放约 2.6GB；根盘 available 从 9.4GB 恢复到 12GB。

运行中的 control plane 仍保留旧 build；本轮没有在未授权情况下切换 service 或启动 live run。
