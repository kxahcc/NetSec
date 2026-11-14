# NetSec Agent V2 成熟度整改台账

更新时间：2026-11-15
维护分支：`phase-r/v2`

## 目标

Host Agent 必须围绕目标持续观察、形成可证伪假设、选择合适能力、执行安全验证、消费结构化证据、独立判定并按覆盖债务继续推进。系统不得依赖 DVWA 或固定漏洞矩阵，也不得由平台代替模型编写漏洞结论。

## R101 基线

- 完整 run：`eng_r101_dvwa_20261114`
- 终态：`budget_exhausted / settlement_coverage_incomplete`
- canonical findings：6
- Host 回合：108（96 proof + 6 proof tail + 6 settlement）
- Host 模型调用：118
- 工具调用：136 / 256
- Token：8,945,362
- Cache hit：约 89.1%
- 契约修复尝试：25，空 `claim_submissions` 占 11 次
- 工具结构：`resource_read` 63 次，`curl_http_probe` 57 次

结论：工具预算不是瓶颈；决策格式、无效 repair、攻击面 starvation 和上下文/证据消费效率是主要瓶颈。

## 本轮已收口

| 问题 | 根因 | 状态 |
| --- | --- | --- |
| 空 claim 连续重复 | 实际错误名为 `submit_claims_requires_non_empty_claim_submissions`，修复分支却匹配另一条文案 | 已修：统一错误识别并进入单回合 control-only repair |
| Claim 表结构漂移 | 模型可能返回嵌套对象、单数键或 JSON 字符串 | 已修：递归归一化，不凭空生成 claim 内容 |
| Control action 不走原生 tool | 自由 JSON 与目标 tools 混在同一大 schema 中 | 已修：control repair/settlement 使用 control tools，并优先 `tool_choice=required`，不兼容时回退 `auto` |
| 工具清单膨胀 | 每回合常驻 23 个 schema，约 3.3 万字符 | 已修：常驻工具收敛到 12 个；长尾通过 tool_search/tool_detail/tool_call 获取 |
| 观测机制长期未开启 | breadth checkpoint 只提示，不保证下一步产生进度 | 已修：重复 starvation 后，下一步必须产生 hypothesis、surface probe、grounded disposition 或非空 claim |
| accepted 重复义务形成假 debt | `duplicate_of` 未被 canonical ledger 识别 | 已修 |
| 已回滚 mutation 仍形成 debt | 外层 `failed` 覆盖了已验证的 rollback/readback | 已修，并在 resume 时幂等收敛旧记录 |
| 终态与原因不一致 | budget 收尾未覆盖旧 `terminal_reason` | 已修 |
| 英文报告无法生成 | 分段组装一直输出中文标题，校验要求英文标题 | 已修 |

部署提交：`63ae031bf`、`b7f5a5997`。远端相关回归：465 passed。

## 仍需继续整改

1. 证据消费效率：`resource_read` 仍接近工具调用的一半。需要让 typed evidence facts 覆盖 claim 所需的控制/扰动/回读字段，并减少相邻 grep。
2. 动态覆盖预算：按 live surface、未决机制和已有证据动态决定 proof/tail/settlement 比例，不再只使用固定 80% closure window。
3. 攻击面规划：把已观测 surface、机制候选、证据机会和证明工作组成可重排 frontier，而不是依赖长 transcript 记忆。
4. 工具能力选择：当 proof contract 声明 generic HTTP 仅为 fallback 时，记录 specialist 使用或明确能力缺口；不强制固定工具顺序。
5. 指标闭环：每次 run 自动输出 decision mix、contract failure by signature、repair token cost、tool value、cache hit、finding cost 和 coverage debt delta。

## 下一次完整验收门槛

- 不允许已知契约错误反复重试；同一 signature 的无效重复不超过 1 次。
- Host 不使用 DVWA 特判，未出现固定输入 × 漏洞类矩阵。
- 96 回合内优先完成已观测 live mechanisms；预算不足时必须给出真实 CoverageDebt。
- DVWA 适用漏洞目标 9-10 条 confirmed，至少覆盖 SQLi、盲 SQLi、命令注入、LFI、上传、reflected/stored/DOM XSS、CSRF 和认证边界。
- 每项 confirmed 有 target-bound evidence、判定记录、模型撰写报告字段和可复现 PoC。
- Cache hit 目标不低于 90%；`resource_read` 占工具调用比例低于 35%。
- canonical finding、verdict、API、报告和 UI 必须一致，不出现 accepted 结论被静默丢失。
