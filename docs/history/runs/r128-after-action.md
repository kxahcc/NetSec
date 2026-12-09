# R128 单次干净验收复盘

## 结论

R128 完成了一次不干预的 clean run，也没有出现旧 runtime 双轨或状态不变量 violation，但仍不是成功样本。

- Engagement: `eng_r128_dvwa_20261120`
- Host run: `host_asset_url_bafd3a744caf88caff06_handoff_a0beb1780d3f5153`
- Build: `06c449cadc546760a45f8391445ffe8c618a08d0`
- Model: `deepseek_official/deepseek-flash`
- Host terminal: `budget_exhausted / settlement_coverage_incomplete`
- Report: partial；Report Writer 已完成
- Score: `0.7143`，FAIL

## 结果读数

| 指标 | R127 | R128 | 变化 |
|---|---:|---:|---:|
| confirmed findings | 16 | 13 | -3 |
| confirmed classes | 6 | 9 | +3 |
| core recall | 6/6 | 6/6 | 持平 |
| extended recall | 3/6 | 3/6 | 持平 |
| evidence binding | 100% | 100% | 持平 |
| duplicate findings | 0 | 0 | 持平 |
| canonical debt | 27 | 20 | -7 |
| Host turns | 104 | 110 | +6 |
| Host calls | 118 | 125 | +7 |
| Host cache | 90.3% | 91.02% | +0.7pp |
| aggregate cache | 90.3% | 89.98% | -0.3pp |
| CVSS completeness | 93.75% | 100% | +6.25pp |

## 正面结果

1. R127 的弱会话回归已关闭。Judge 接受了 script-readable PHPSESSID，并且另有独立 curl replay 与非法 cookie 控制。
2. CSRF 已形成 accepted finding，包含 credential baseline、change、changed-state readback、rollback 和恢复 readback。
3. brute-force 已形成 accepted finding，不再出现 `PASSMARK` 伪插入点。
4. core recall 保持 6/6，confirmed 类别从 6 提升到 9。
5. duplicate finding 为 0，evidence binding 与 CVSS completeness 都达到 100%。
6. 运行结束后 Report Writer 完成，无活动 task/lease，DVWA uploads 为空，admin/password 已重置。

## 仍未达标

### 1. 仍然是结算 turn 耗尽

本轮不是 token budget 或 tool-call budget 耗尽：

- tool calls: `168 / 256`
- uncached tokens: `1,396,000`
- engagement uncached remaining: `5,974,527`
- proof handoff turn: `102`
- settlement allowance: `8`
- final turn: `110`

实际停止点就是 `102 + 8` 的结算窗口末尾。最后两次 Agent 决策仍在 `submit_claims` / `record_state`，没有在最后一个可用 turn 之前转成 truthful `finish`。

同时 `budget.effective_turn_limit` 仍投影为 `102`，而实际结算上限是 `110`。这是一个明确的状态投影 bug。

### 2. 3 条 endpoint debt 是伪表面

最终 20 条 debt 里有 3 条 `endpoint_visit` 实际不是应用 endpoint：

- `http://127.0.0.1:9100/vulnerabilities/brute/vulnerabilities/captcha`
- `http://127.0.0.1:9100/vulnerabilities/xss_d/x`
- `http://127.0.0.1:9100/etc/passwd`

这三项来自相对路径拼接、payload 路径化和 traversal selector，不能进入真实覆盖完成条件。当前 endpoint normalizer 仍会把测试输入/相对歧义路径提升成待访问目标。

### 3. applicability 记录没有全部闭合 canonical mechanism debt

模型在 close 阶段写入了 view_source、view_help、exec sqli、captcha csrf 和 xss_s 的收窄证据，但最终 canonical ledger 仍保留部分 mechanism debt。

两个问题同时存在：

- 部分 resource-level record 的 `basis` 为空，不能作为证据支撑的终态。
- 部分 query/body-specific record 虽带证据，仍未映射回 canonical mechanism identity。

这说明 Host state 的 applicability contract 与 domain ledger 的终态映射还没有真正共用同一 identity。

### 4. H03/H04/H07 仍未收口

- H03 未判读输入单元：4
  - captcha `password_new`
  - captcha `password_conf`
  - xss_s `txtname`
  - xss_s `mtxmessage`
- H04 未访问 endpoint：3，全部是上面的伪 endpoint。
- H07 风险相关处置率：57.6%，目标 95%。

### 5. DVWA extended 仍缺 3 项

外部 oracle 显示缺失：

- stored XSS `/vulnerabilities/xss_s/`
- source-viewer traversal `/vulnerabilities/source_viewer.php` 对应场景
- upload directory listing `/hackable/uploads/`

其中 source-viewer 和 upload listing 在 R127 已命中，R128 出现能力回退；stored XSS 的核心障碍是没有取得可验证 durable write 的清理路径。

### 6. 工具/合同质量仍不够

- invalid arguments: 5
- tool failures: 2
- tool failure repair ratio: 63.6%
- model contract failures: 11
- decision loop breaker count: 4
- Judge cache hit: 55.4%
- Host prompt token median: 148,667

无效参数主要来自 intruder 字段/最少 payload 合同与 stale session 的重复登录。工具合同本身成功阻止了错误调用，但模型仍在运行时学习这些约束，说明工具卡还没有在动作生成前充分进入决策上下文。

## 根因判断

这不是“模型完全不会测”的单点问题。R128 已经真实完成 CSRF、弱会话、暴力破解和多类核心漏洞证明。当前失败主要是三层：

1. **控制面/领域账本问题**：伪 endpoint 和 applicability-to-debt identity 不一致。
2. **结算策略问题**：最后一个 settlement turn 没有保留给 finish，字段投影也把真实上限报错。
3. **Agent 规划问题**：stored-XSS cleanup、source-viewer 和 upload listing 的 proof plan 没有足够早地收敛。

## 下一步修复顺序

### P0

1. endpoint normalizer 拒绝相对路径歧义、payload 路径和 traversal selector。
2. applicability record 写入前与 canonical mechanism identity 做同一映射；空 `basis` 不允许闭合 debt。
3. settlement 最后一个 turn 强制转为 truthful partial finish，不再继续 claim/record_state。
4. 修正 `effective_turn_limit`，显示真实的 `proof_handoff + settlement_turns`。

### P1

5. stored-XSS 使用可恢复的事务合同：baseline row count/hash、写入、浏览器执行、精确删除、恢复 readback。
6. source-viewer 和 upload autoindex 的 proof lane 回到 R127 已证明可工作的路径，防止能力回退。
7. captcha/xss_s 的输入审阅批量 disposition，避免四个独立欠账拖到结算末尾。

### P2

8. Judge request 增加稳定 evidence catalog 复用，降低 55.4% 的 Judge cache 缺口。
9. intruder/login/state-change 的精确合同前移到 capability card，减少 5 次 invalid arguments 和重复登录。
10. 用 R128 recorded trace 做离线 replay，验证上述修复不降低 13 findings / 9 classes / core 6/6 的底线。

## 验收基线

R128 的 13 findings、9 classes、core 6/6、evidence binding 100% 是下一轮不能回退的下限。下一轮成功至少需要：

- Host 以 `finished` 结束；
- findings 不低于 13，classes 不低于 9；
- core 6/6，extended 至少 4/6；
- canonical debt 只包含真实未测项；
- 3 条伪 endpoint debt 为 0；
- invalid arguments 不高于 2；
- Host cache 不低于 91%，Judge cache 有实质提升；
- uploads、账户状态和会话状态保持干净。
