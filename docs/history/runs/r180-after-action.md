# R180 clean acceptance run（2026-11-27）

## 结论

R180 是本次唯一授权的 live run，没有补跑或重跑。最终验收为 **FAIL**：

- 能力：13 个 canonical findings，core recall 5/6，extended recall 2/8。
- 效率：116 turns、127 次 Host 模型调用、cache 81.36%、prompt 中位数 60,791 tokens。
- 终态：worker 最终审计为 `budget_exhausted / unresolved_work_at_settlement_end`，settlement 仍有 22 条 blocking debt。
- 报告：`target-loop:complete` 返回 HTTP 400；Host run 仍显示 `running`，Report Writer 未调度，`report.md` 只有“报告尚未生成”。

## 运行身份

- Engagement：`eng_r180_dvwa_20261127`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_1b772ccea6bfa91e`
- Mission：`mission_e2d3838fcf8c47253f57232a`
- Graph run：`graph_run_ac4a2e10391f645007550bf6`
- Build：`b9f7db73c687d400ca87cc61af03c57565486489`
- Package SHA256：`5f20f0848c040d71d1bac6932742ea322b41a426279537994b112631c12a1269`
- Model：`deepseek_official / deepseek-flash`
- 规范目标：`http://127.0.0.1:9100/`
- 运行时间：2026-11-26T22:13:04Z 至 2026-11-26T23:00:06Z（约 47 分钟）

## 冻结读数

| 指标 | R124 高水位 | R180 | 结果 |
|---|---:|---:|---|
| unique confirmed findings | 20 | 13 | FAIL |
| confirmed classes | 9 | 8 | FAIL |
| core recall | 1.00 | 0.8333 | FAIL |
| extended recall | 0.8333 | 0.25 | FAIL |
| 证据绑定率 | 1.00 | 1.00 | PASS |
| endpoint coverage | 0.9831 | 0.7073 | FAIL |
| input coverage | 0.2766 | 0.1556 | FAIL |
| provider cache hit | 0.8983 | 0.8136 | FAIL |
| prompt median tokens | 115,798 | 60,791 | 改善，但仍低于目标 |
| Host turns | 117 | 116 | 未改善 |
| Host model calls | 148 | 127 | 改善，但仍低于目标 |
| transcript compactions | 0 | 0 | PASS |
| duplicate successful actions | 13 | 1 | 改善，但仍非 0 |
| contract failures | 未形成当前口径 | 16 | FAIL |
| scorecard | 0.7188 / FAIL | 0.6735 / FAIL | 回退 |

13 个 finding 包含 5 个 core、2 个 extended 和 6 个 oracle 外结果。额外命中为 default credentials、blind SQLi、config directory listing、`config.inc.php.dist`、`config.inc.php.bak`，以及一条把 target 写成 `config.inc.php`、正文却再次证明 `.bak` 的 finding。后者与前一条是同一根因和同一 PoC 的语义重复；oracle 的精确 URL 去重却计为两条，因此真实语义唯一 finding 至多为 12。

## 缺失能力

- core：`file-upload`。
- extended：stored XSS、CSRF password change、CSP bypass、upload-directory listing、user-directory listing、authenticated phpinfo。
- upload、CSRF、stored XSS、CSP、JavaScript 页面已访问，但没有形成可接受 proof。
- `/hackable/uploads/` 与 `/hackable/users/` 从未进入 discovered endpoint；父目录 probe 没有实际工作。
- `/index.php`、`/instructions.php`、`/dvwa/js/dvwaPage.js` 仍未访问。

## 终态与报告缺陷

`host.session.finished` 同一 payload 同时出现：

```text
transition=budget_exhausted
terminal_status=finished
turn_index=116
settlement.complete=false
settlement.debt_count=24
```

worker 最终审计正确给出 `budget_exhausted / unresolved_work_at_settlement_end`，但 `POST .../target-loop:complete` 返回 HTTP 400。离线复现得到：

```text
ContractViolation: terminal host target state is immutable:
finished@116 -> budget_exhausted@116
```

根因是终态提交顺序冲突：transition sink 先持久化 `finished@116`；最终审计发现 blocking debt 后要改成 `budget_exhausted@116`；持久化合约拒绝终态重写；Host run、完成事件、证据同步和 Report Writer 入队因此中断。现有测试分别覆盖纠正函数和终态不可重写，却没有覆盖这条跨层生产序列。

## 为什么结果仍然回退

1. **claim 结算挤占证明窗口。** 116 turns 中有 18 次 `submit_claims`，最终只有 13 accepted、15 verdicts；大量时间用于重交、修订和重复 config disclosure，file upload、CSRF、CSP 没有完成。
2. **state-change workflow 没有可恢复闭环。** 4 次调用全部失败。stored XSS 曾断言不存在的 `txtname`，随后又错误期待 POST 返回 302；实际返回 200。实际表单 `txtName`、`mtxMessage`、`btnSign`、`btnClear` 已在反馈中出现，模型仍使用错误合同，说明结构化失败没有稳定转成下一步动作。
3. **核心能力调度过晚。** upload 页面被看到但无文件提交；CSRF 未驱动；CSP/JavaScript 只做 GET。proof tail 到 turn 108 才开始，settlement 随后冻结 mutation。
4. **语义去重不足。** URL 级去重把同一 `.bak` disclosure 计成两个 finding，并让其中一条 canonical target 错绑到 `config.inc.php`。
5. **缓存问题不是 compaction。** 本次 0 次 compaction；但 stable prefix 约 7.9K chars，动态 target state 与证据 workboard 持续变化；Host/Judge cache 分别 81.90%/76.86%。R124 prompt 更大却有 89.83% cache，说明问题在稳定前缀和动态尾部布局。
6. **Judge 没有批处理。** 20 次 Judge 调用全部是单 claim batch，尾部持续变化，放大结算成本。
7. **RSS 仍不可证明。** 最终 state 没有周期 `host_process_memory` 样本，只能记 `unavailable/WARN`。

## 工具与合同异常

- `http_state_change_workflow`：4 次，0 成功。
- `resource_read`：75 次，66 成功、9 失败。
- `curl_http_probe`：128 次，117 成功、1 失败。
- `browser_verify`：11 次成功，但 stored XSS 合同未闭合。
- behavior-strict replay 检出一次重复成功 action：turn 15 -> turn 23，`curl_http_probe`，相同 fingerprint。
- state-invariant replay：PASS；behavior-strict：FAIL。

## 验收门

- scorecard：`FAIL`，0.6735。
- oracle：core 5/6，extended 2/8，release capability floor FAIL。
- release gate：`passed=false`、`contracts_ready=false`、`release_accepted=false`。
- Host run 仍为 `running`；active tasks/leases 为 0/0。`report_pending=false` 只是因为没有成功创建 Report Writer 任务，不代表报告完成。

## 冻结产物

- `docs/r180-acceptance-scorecard.json/.md`
- `docs/r180-dvwa-oracle.json`
- `docs/r180-host-contract-replay.json`
- `docs/r180-host-contract-trace.json.gz`
- `docs/r180-behavior-trace.json.gz`
- `docs/r180-final-state.json.gz`
- `docs/r180-events.json.gz`
- `docs/r180-run-report.md`
- `docs/r180-release-gate.json`

## 再次 live run 前必须关闭

1. Host 终态只提交一次：最终审计完成后再原子写 terminal state、Host run、完成事件、证据同步和 Report Writer 入队。
2. 为 `finished@116 -> budget_exhausted@116 -> HTTP 400` 建立 fail-first replay，断言最终无 `running`、无报告悬挂。
3. state-change workflow 结构化返回实际字段、状态码、readback/rollback 缺口；第二次相同语义失败必须换策略或终结。
4. settlement 前为未覆盖的高价值机制保留执行窗口；不能到 proof budget 用尽后才处理 upload/CSRF/stored XSS/CSP。
5. verdict 创建时冻结 canonical identity，并增加证据/根因级语义去重。
6. 保持 900K profile 的 transcript watermark 不低于 316,800；通过稳定前缀和动态 workboard 布局改善缓存，不能缩短 transcript。
7. 强制记录周期 RSS 样本。
8. 只有上述门、R124/R145 能力 floor、behavior-strict、报告生命周期和 scorecard 全部通过，才能批准下一次 live run。

## R180 后置确定性修复

历史 R180 结果保持不变。以下修复已由 commit `f37076286` 落地，并在 clean tree 上通过
`34/34` deterministic replay、`4660 passed` unit 与 `170 passed` guard：

- Host completion 现在允许唯一的、同 revision 的 worker 审计降级
  `finished -> budget_exhausted/contract_repair_exhausted/failed/cancelled`，且必须携带
  `worker_terminal_outcome_overrides_host_state` 标记；没有标记的终态改写和任何 resurrect
  仍被拒绝。worker 也会拒绝控制面回写的 completion status 不一致。
- state-change workflow 的 baseline 或后续阶段失败会返回真实 form 字段、required、action、
  method、预期与实际状态码，并在 Host 中形成结构化 action reflexion。只改 payload marker
  的重复提交归入同一 failure shape；修正字段名或状态合同才会形成新的 action shape。
- 资源型 finding 的 canonical subject 取 PoC 的首个明确 request subject。R180 冻结状态重新
  投影为 12 个语义 finding，`config.inc.php.bak` 的两个 accepted verdict 合并到同一 finding，
  不再把 control request 当作第二个漏洞。
- provider history projection 优先使用 `budget.transcript_max_tokens`。R180 的
  `316800-token` 配置不再错误回落到 400K-character 阈值；冻结 transcript 重新投影为
  0 history chunk、0 projected-message compaction，同时小窗口配置仍正常压缩。

这些是 deterministic contract 修复，不会把 R180 的 13 个历史 finding 追认成更高能力。
R180 capability recovery 仍为 `empirical_pending`，下一次 live run 仍需单独授权。
