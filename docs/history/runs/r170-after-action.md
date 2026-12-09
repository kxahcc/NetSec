# R170 clean acceptance run 事后审计（2026-11-25）

## 结论

R170 是用户明确授权的唯一一次 clean acceptance run，没有补跑。结果冻结为
**FAIL / NO-GO**。本轮能力明显恢复，但终态、coverage closure、proof 前置调度、
state-change workflow 和 Report Writer 单次生命周期仍未成熟。

- Engagement：`eng_r170_dvwa_20261125`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_3661e11446f7aa12`
- Build：`3f0c9ecc0840743826182b30b062683dd569d903`
- Exact package SHA256：`cf89accc2771c7ef135a6e80e86d479f76849bc4a5a47f2084f5d403bf96e90c`
- 模型：`deepseek_official / deepseek-flash`
- Kali 控制面：`10.134.86.80`

Host target loop 在 turn 116 以
`budget_exhausted / unresolved_work_at_settlement_end` 结束。Report Writer 最终完成，
运行后 active task 和 active lease 均为 0；但本轮出现过两个 Report Writer 完成事件，
behavior-strict 将其识别为报告维护事件重新开启 writer。

## 能力结果

- 20 confirmed / unique findings，0 duplicate，9 classes。
- 21 accepted verdicts 聚合为 20 findings；其中同一 canonical finding 正确保存了两个
  accepted verdict alias，没有 orphan accepted verdict。
- core recall `6/6 = 100%`。
- extended recall `5/8 = 62.5%`。
- evidence binding `100%`。
- surface observation misclassification `0`。
- endpoint coverage `79.31%`；input coverage `23.26%`。

相对历史基线：

| 指标 | R124 | R169 | R170 |
|---|---:|---:|---:|
| unique findings | 20 | 12 | 20 |
| core recall | 6/6 | 5/6 | 6/6 |
| extended recall | 5/6 | 3/8 | 5/8 |
| cache hit | 89.82% | 76.51% | 83.15% |
| host turns | 117 | 115 | 116 |
| host model calls | 148 | 126 | 131 |

R170 重新获得 file upload、brute force、user directory listing 和 authenticated phpinfo。
仍缺 CSRF password-change、CSP bypass 和 upload-directory listing，因此 capability floor
仍失败。

## 为什么仍是 budget_exhausted

本轮不是 token 或 tool 数量先耗尽：

- `max_turns=96`，proof tail 为 12，最终 `effective_turn_limit=116`。
- proof tools 在 turn 108 冻结，剩余 8 个 settlement turns 只能整理已有证据。
- 冻结时只执行了 221 个工具动作，tool cap 为 256；仍有 35 个工具动作额度。
- engagement 仍有约 5.96M uncached token 额度。
- tools 冻结时 canonical debt 为 35：33 blocking、2 deferrable。

最终债务构成：

| debt kind | count |
|---|---:|
| mechanism | 15 |
| evidence_triage | 8 |
| surface_review | 7 |
| endpoint_visit | 5 |

根因不是“模型最后没选 finish”，而是平台直到 turn cap 才停止 proof。此时 CSRF、
CSP/JavaScript XSS、view-source traversal、captcha 等仍未证明，而 settlement 无权产生
新的 target evidence。模型只能如实保留 33 条 blocking debt 并进入 partial finish。

## 主要根因

### 1. Mandatory proof 没有前置，coverage debt 没有随预算收敛

Host 从早期回合就知道 7 个 mandatory proof surfaces，包括 CSRF、CSP/JSONP、
JavaScript 和 view-source。运行仍把大多数预算用于广度发现、补充扫描和低收益审查。
从 turn 9 到 settlement 前，live `coverage_gaps` 长期停在 26；最终 canonical debt 反而
增至 35。

这仍是之前反复出现的“平台知道欠账，但只在最后窗口提醒模型”的问题。正确合同不是继续
增加 cooldown 或硬编码漏洞优先级，而是把 proof-budget risk 前置到统一 frontier：

- 必须在 proof window 的中点前启动 mandatory contract closure；
- 每条 debt 必须明确是“需要观察”“需要变更”“需要回读”还是“策略阻断”；
- 工具冻结前必须按缺失证据类型保留足够专用 tail，而不是冻结后再要求模型完成 proof；
- 不得把禁止的动作写成已测试的 negative proof。

### 2. State-change workflow 仍靠失败试错学习合同

7 次 `http_state_change_workflow` 中只有 1 次完成：

- turn 22：缺少 `change/rollback/readback` 参数；
- turn 23：restoration mismatch；
- turn 36：stored-XSS marker 在 change/readback 中缺失；
- turn 39：唯一完整成功；
- turn 66：JavaScript XSS post-change readback 断言失败；
- turn 69/70：登录基线断言失败，没有执行 mutation。

这说明 session 有效性、marker binding、baseline/change/readback/rollback 仍没有形成一个
动作前可验证的 ProofPlan。尤其 turn 69/70 的认证丢失意味着长时间 Host 会话没有在关键
mutation 前自动校验 session，而是把失败留给工具。

### 3. CSRF 证明被延迟到不可执行阶段

系统正确识别 CSRF 为 mandatory state-change contract，但模型直到 tools 冻结后才说明：
credential mutation 需要修改密码并恢复，已被运行时策略和 settlement freeze 阻止。

这不是允许直接放宽风险策略的理由。设计缺口是：

- 没有提前决定该动作是允许的可逆事务、需要人工批准，还是明确 not-applicable；
- 没有为可逆敏感变更定义 baseline、隔离身份、补偿恢复和独立 readback；
- 没有在预算早期暴露“此 proof 在 stop boundary 后永远无法完成”。

### 4. Upload directory 能力在 cleanup 与 exposure readback 顺序上丢失

file upload 本身已经成为 accepted finding。父目录 `/hackable/uploads/` 只看到了空
autoindex，随后上传内容已被清理，因此无法证明目录中出现了上传 artifact。模型最终把该
claim 保留为 truthful debt。

这说明 upload proof plan 仍缺少“change → upload readback → parent-directory probe →
rollback → post-rollback readback”的原子阶段。只自动生成父目录探测点不够，必须在
artifact 仍然存在时产生 evidence。

### 5. Report Writer 仍会被自身维护事件重新开启

时间线：

- `18:20:35Z` 第一次 Report Writer 完成；
- `18:20:46Z` 出现新的 maintenance `report.draft_created`；
- `18:20:50Z` 第二个 report-writer task 被创建并运行；
- `18:24:18Z` 第二个 Report Writer 完成。

最终任务和租约都收敛为 0，报告可读；但 behavior-strict 的
`report_writer_reopened_by_plumbing` 正确失败。此前“Report Writer 自己触发自己”并未完全根除。

### 6. 上下文不再是“强制压缩”问题，但缓存仍未达标

- overall cache `83.14%`，比 R169 的 `76.51%` 恢复 6.63 个百分点；
- host cache `84.47%`，比 R169 明显改善；
- evidence Judge cache 只有 `55.58%`；
- prompt median `80,349` token，host prompt median `75,381`；
- compaction `0`。

因此主要问题已经从“频繁压缩”转为 Judge 请求和动态 frontier/claim tail 的缓存前缀不稳定。
不能通过降低 316,800 transcript watermark 来伪造改善。

### 7. 覆盖 gate 和风险输入判读仍未完成

- 5 个 discovered endpoint 未访问；
- 4 个 input unit 没有 applicability judgement；
- 19 个被模型标记为风险相关的输入没有终态或带依据的 narrowing；
- 58 个 discovered endpoints 中 visited 46，surface-reviewed 16；
- 43 个 input points 的原始 payload execution coverage 为 23.26%。

这说明 `surface_review` 和 `evidence_triage` 仍然粒度过细，并且没有随证据成熟自动合并成
可解释 disposition。继续增加 fairness/cooldown 会重复“平台替模型调度”的旧问题。

### 8. 运行效率和资源

- 116 turns、131 Host model calls、221 completed tool actions。
- 15 次 contract failure、5 次 decision-loop breaker。
- 10 次 invalid tool arguments。
- 1 次重复成功工具动作（turn 38 重复 turn 24）。
- tool failures 后的修复率 45.5%。
- RSS 从约 740MB 增至约 810MB，增量 69.9MB，peak 876MB；增量门通过，但绝对内存仍高。
- 本 engagement 未出现 HTTP 400/500；R169 的 naive datetime heartbeat 错误未复发。

## Gate 结果

- Acceptance scorecard：`0.66 / FAIL`。
- replay invariants：PASS，`violations=0`。
- behavior-strict：FAIL，原因是重复成功工具动作和 Report Writer 被 plumbing 重开。
- capability high-watermark：FAIL，缺少 CSRF 与 upload-directory 两个历史能力。
- closure ledger / runtime ownership / exact provenance：PASS。
- maturity gate：FAIL。
- release gate：FAIL。

还发现验收口径不一致：scorecard 的 DVWA profile 将 confirmed-finding 门写成 21，
而 `release-capability-baseline.json` 的 finding floor 与 R124 高水位是 20。该差异不能
通过静默降低任何一个 guard 解决，必须以明确的跨轮 benchmark policy 统一。

## 冻结产物

- `docs/r170-acceptance-scorecard.json/.md`
- `docs/r170-dvwa-oracle.json`
- `docs/r170-capability-gate.json`
- `docs/r170-contract-replay.json`
- `docs/r170-maturity-gate.json`
- `docs/r170-release-gate.json`
- `docs/r170-provenance.json`
- `docs/r170-runtime-failures.json`
- `docs/r170-host-contract-trace.json.gz`
- `docs/r170-behavior-trace.json.gz`

## 下一步纪律

R170 不再补跑。下一阶段先基于 R170 frozen trace 完成 fail-first 和离线 closure：

1. 统一 terminal/proof/settlement 的 turn、tool 和 token 预算决策，避免 tools 在仍有大量
   mandatory proof 时被冻结。
2. 把 mandatory proof 的缺口类型和 stop boundary 前置到统一 frontier。
3. 让 state-change workflow 在动作前验证 session、参数、marker、rollback 和 readback。
4. 重做 upload 事务的父子资源阶段顺序。
5. 关闭 Report Writer 维护事件重开自身 writer 的路径。
6. 统一 scorecard 与 release baseline 的 finding floor，删除相互冲突的验收真值。
7. 用 R170 trace 做离线反事实，必须保持 20 findings、core 6/6，并恢复 CSRF 与
   upload-directory，再设计更低的 turn/call 和更高 cache。

在新的 exact package、全量回归、same-package 测试、deterministic replay 和 release gate
全部通过前，不得启动下一次 live run。
