# R125 十四项缺陷整改清单

本清单把 R125 复盘中的 14 项问题逐项映射到实现合同和测试。状态表示代码与离线合同已收口，
不表示尚未执行的新一轮真实 run 已经通过。

| ID | R125 缺陷 | 实现整改 | 状态 |
|---|---|---|---|
| 1 | Native tool-call 缺失导致关键事务过早 settlement | 普通 no-call 在 3 次后进入 settlement；存在未恢复 mutation 或恢复语义时允许 5 次 bounded repair，并保存独立的 recovery limit/critical marker | 已实现并通过合同测试 |
| 2 | CSRF change/readback/rollback 不稳定 | state-change 子请求 schema 强制 `assert_contains` 或 `assert_not_contains`；失败 payload 增加 `failure_class` 和 `next_repair`；proof plan 固定 baseline/tokenless-change/readback/rollback/final-readback 序列 | 已实现并通过合同测试 |
| 3 | Source-viewer traversal 缺少 proof planning | `view_source`/source selector 仍能生成 path traversal；proof plan 增加 control-selector、traversal-selector、file-readback、cleanup-if-written 序列 | 已实现并通过合同测试 |
| 4 | Upload autoindex finding 绑定到错误 endpoint | 新 trajectory 从 workflow nested request 与 `Index of` 响应选择真实 subject；canonical reducer 还会从已接受 finding 的证据化 PoC/description 修正资源级 target | 已实现；用 R125 保存状态重算后 target 为 `/hackable/uploads` |
| 5 | Brute force 没有进入证明闭环 | success-auth form 同时生成 `auth` 与 `brute_force`；intruder 产生 bounded repetition、rate-limit absence、credential-validity oracle typed facts；合同要求重复观察并有 throttle/lockout 结论 | 已实现并通过合同测试 |
| 6 | Evidence triage 未完成 | `finish` 现在可以原子携带 `applicability_records` 和 `surface_review_records`，无需额外 record_state turn；同证据的 accepted claim 会自动消费相同 class 的 opportunity | 已实现并通过合同测试 |
| 7 | Terminal claim 重复提交 | settlement 中第一次 terminal resubmission 就设置 claim cooldown，并明确要求用带 disposition 的 finish 收尾；semantic duplicate breaker 仍保留 | 已实现并通过合同测试 |
| 8 | Model contract failure 偏高 | native no-call 与通用 model-contract failure 分开计数；critical recovery 不继承普通 settlement 的短阈值；finish/record_state schema 保持一致 | 已实现并通过合同测试 |
| 9 | Context 随 transcript 增长 | recovery instruction 原位更新，不重复追加；单 tool-result batch 上限从 2000 降到 1600 chars；每个 tool result 的 typed fact preview 最多 4 条、每字段 160 chars | 已实现；完整 durable facts 仍保留 |
| 10 | Tool failure repair 率低 | state-change 无效子请求在 schema 层拒绝；工具失败 payload 显式返回修复类别和下一修复动作；invalid assert/status 不再执行 mutation | 已实现并通过合同测试 |
| 11 | Report 因覆盖债务停在 partial | 不伪造成功：finish 原子 disposition、自动 evidence consumption 和 complete-frontier reducer 一起减少错误 partial；只有真实 proof debt 才保留 truthful partial | 已实现；仍需下一次真实 run 证明能归零 |
| 12 | CVSS 覆盖不足 | `cvss` 成为 claim report_fields 的必填字段，不再依赖事后评分补齐 | 已实现并通过 schema 测试 |
| 13 | `work_order_count` 与 canonical debt 混淆 | Host context 增加 `canonical_debt_count`、`canonical_debt_by_kind`；状态摘要标记 work-order 不是完整 frontier 并读取 latest settlement counts | 已实现并通过测试 |
| 14 | 报告叙事弱化 confirmed findings | deterministic executive summary 直接列出 confirmed finding 数和 Host 终态，再列资产、候选和覆盖读数 | 已实现并通过报告测试 |

## 验证

- 相关 Host、ledger、context、worker、proof、tool、report、status digest 套件：717 passed。
- contract replay、coverage、projection、input、proof identity、acceptance/oracle 套件：146 passed。
- Ruff `E4,E7,E9,F`：通过。
- `compileall`：通过。
- `git diff --check`：通过。

## 尚未宣称

- 尚未启动新的 full run。
- R125 的历史结果不会因为离线 reducer 修复自动变成成功；新的 subject binding 和 coverage 负责后续运行。
- 真实模型是否稳定使用 finish 内嵌 disposition、brute-force proof sequence 和 critical recovery 窗口，仍需一次干净验收运行确认。
