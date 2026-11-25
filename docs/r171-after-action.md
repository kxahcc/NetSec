# R171 clean acceptance run 事后审计（2026-11-25）

## 结论

R171 是用户明确授权的唯一一次 clean run，没有补跑。Host run 在 turn 116 以
`budget_exhausted / settlement_coverage_incomplete` 结束；独立 Report Writer 随后完成，
active task、active lease 均为 0，但报告仍是 partial draft。因此最终验收为
**FAIL / NO-GO**。

- Engagement：`eng_r171_dvwa_20261125`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_023632bd0d173998`
- Build：`dbec76c94f2384564eca9dd8d8c555f1e0899835`
- Exact package SHA256：`4f88abd50f7f5a791e987140bcf4b525a1be9b5f222df788361baeb8e393c8f1`
- 模型：`deepseek_official / deepseek-flash`
- 控制面：`10.134.86.80`

## 正面结果

- 20 unique confirmed findings，0 duplicate confirmed，10 个 class。
- core recall `6/6 = 100%`。
- extended recall `7/8 = 87.5%`。
- evidence binding `100%`，surface observation misclassification `0`。
- 恢复 CSRF password change、upload-directory listing、user directory、phpinfo、brute force。
- 仅剩 CSP bypass 未进入 accepted capability。
- endpoint coverage `83.02%`，input payload coverage `29.27%`。
- Report Writer 只生成一个完成事件；没有再次出现 completed writer 被 plumbing 重开。
- 运行结束后 active task、active lease 均为 0。

## 最终指标

| 指标 | R170 | R171 |
|---|---:|---:|
| unique findings | 20 | 20 |
| core recall | 6/6 | 6/6 |
| extended recall | 5/8 | 7/8 |
| cache | 83.15% | 83.88% scorecard / 84.12% replay |
| prompt median | 80,349 | 82,151 |
| turns | 116 | 116 |
| model calls | 131 | 131 |
| completed tool calls | 221 | 175 |
| contract failures | 15 | 17 replay |
| duplicate successful actions | 1 | 11 |
| RSS growth | 69.9MB | 0 |

## 为什么仍是 budget_exhausted

预算不是 token 或工具数量先耗尽：

- `max_turns=96`，proof tail 12，`effective_turn_limit=116`；
- `max_tool_calls=256`，实际使用 168；
- uncached token 仍有充足额度；
- proof tail 从 turn 96 持续到 turn 108，但在 turn 116 仍有 25 条 blocking debt 和 3 条 deferred debt；
- 最终末次模型动作描述了 CSP 的 narrowed claim，但执行环境在 claim/Judge 前到达有效 turn limit。

coverage debt 构成为：mechanism 10、evidence triage 7、surface review 5、endpoint visit 5、
proof 1。settlement 还保留 4 个未判读 input unit、5 个未访问 endpoint；这些不是可以隐藏的
“完成”。

## 核心缺口

### 1. 跨 turn 重复动作断路器仍未闭环

behavior replay 检测到 11 次 successful identical action，全部是 `curl_http_probe`：

- `/vulnerabilities/xss_s` 在 turn 33 后于 38、66、72 再次读取；
- `/hackable/uploads/` 在 turn 28 后于 73、78 再次读取；
- `/vulnerabilities/csp/` 在 turn 25 后于 turn 90 再次读取。

同 batch exact duplicate 的阻断已存在，但成功结果没有跨下一回合形成持久决策约束，导致重复
读取继续消耗判断回合、cache 前缀稳定性和模型调用。

### 2. CSP evidence 已经出现，但没有在 stop boundary 前变成 terminal claim

最终存在 JSONP callback response、browser execution、cookie script access 和 POST 响应。
但 CSP hypothesis 最终为 `not_attempted`，原因是
`proof_budget_exhausted_before_required_lane_evidence`。这说明证据生成和 claim-ready/Judge
之间仍存在时序缺口：生成最后一块证据太晚，没有预留把 claim 送进 Judge 的回合。

### 3. 运行效率未达到目标

- cache target 90%，实际 84% 左右；
- prompt target 80,000，实际 82,151；
- turns target 80，实际 116；
- model calls target 90，实际 131；
- contract failures target 0，实际 17；
- duplicate actions target 0，实际 11。

非回退 floor 也失败：prompt、contract failures、duplicate actions 和 cache 双投影不一致。

### 4. 报告仍为 partial draft

报告为 `reportdoc_f61fabf563229db7382b:r1`，`report_partial=true`，stage 仍为 `draft`。
这是终态 truthfulness 的正确结果，但说明覆盖率没有收敛完成，不能视为完整验收。

## Gate 结果

- Capability historical high-watermark：PASS。
- Release capability floor：FAIL，唯一缺项 `csp-bypass`。
- Replay invariants：PASS。
- Behavior strict：FAIL，11 次 duplicate successful action。
- Runtime ratchet：FAIL，non-regression 与 targets 均失败。
- Scorecard：`0.6939 / FAIL`。
- Maturity gate：FAIL。
- Release gate：FAIL。

## 冻结产物

- `docs/r171-acceptance-scorecard.json/.md`
- `docs/r171-dvwa-oracle.json`
- `docs/r171-capability-gate.json`
- `docs/r171-contract-replay.json`
- `docs/r171-maturity-gate.json`
- `docs/r171-runtime-ratchet.json`
- `docs/r171-release-gate.json`
- `docs/r171-runtime-failures.json`
- `docs/r171-host-contract-trace.json.gz`
- `docs/r171-behavior-trace.json.gz`

## 纪律

R171 不补跑。下一步必须先基于该 trace 修复跨 turn duplicate breaker、CSP claim deadline、
context/cache 和 runtime metric projection，再完成离线 replay、全量回归、exact package、
Kali 同包回归和 release admission；在这些门全绿前不得再启动 live run。
