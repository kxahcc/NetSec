# R127 单次验收运行复盘

## 结论

R127 只运行一次，最终仍为 `budget_exhausted`，但相较于 R125 出现了明确的能力改进，也暴露出一个事实解析 bug。

- Build：`1877afbc016c`
- Host：104 turns，118 model calls。
- Cache：90.3%。
- Findings：16，unique 16，duplicate 0。
- Classes：6。
- Core recall：6/6。
- Extended recall：3/6。
- Evidence binding：100%。
- CVSS completeness：93.75%。
- Score：0.6735，FAIL。
- Host terminal：`budget_exhausted / settlement_coverage_incomplete`。

## 正面进展

1. Source-viewer path traversal 已被真实发现并绑定 finding。
2. Upload autoindex 已绑定到 `/hackable/uploads/`，不再是错误的 POST 表单 target。
3. CVSS 必填合同生效，覆盖率从 R125 的 55% 提升到 93.75%。
4. Cache 从 R125 的 88.85% 提升到 90.3%。
5. Context growth 从 11.01 降到 1.38，无 compaction。
6. 状态不变量 replay 无 violation。
7. 靶场上传目录为空。

## 为什么仍失败

### 1. 0 长度 HTTP 响应被误判为 content_readback

`/config/config.inc.php/p9f2pathinfo` 返回：

- HTTP 200
- `Content-Length: 0`
- 空 body

旧 typed-fact 解析把 HTTP headers 的 139 个字符当成 readback content，产生 claim-ready `info_disclosure`。

这导致 settlement 在 turn 100-104 反复提交低价值 config path claims，而不是处理真正的 proof debt。

运行后已修复：HTTP typed evidence 现在只读取 header/body 分隔符后的 body；`Content-Length: 0` 不再产生 `content_readback`。依赖该 evidence 的 opportunity 不再 claim-ready。

### 2. Brute-force 机制被识别，但 proof 执行方式错误

模型正确识别了 `/login.php` 和 `/vulnerabilities/brute` 的 brute-force frontier，但实际 intruder 调用使用了：

- `insertion_point=PASSMARK`
- 1–3 个 payload
- 0 个 credential-validity match

因此没有生成 bounded repetition 或 credential-validity oracle typed fact，brute-force 最终仍是 proof/mechanism debt。

问题不在机制发现，而在 proof plan 没有把输入字段、最小重复次数和成功/失败 oracle 变成可执行的工具动作。

### 3. Settlement 首轮仍有无效工具意图

turn 96-98 模型仍产生 `execute_tools` 意图，但目标工具已冻结。平台通过 claim-repair close 处理，却消耗了三轮。turn 99 的 finish 又被 claim triage 拒绝，随后 turn 100-104 消耗在 config 空响应 claim。

修复 0-body bug 后，这个特定长尾应消失，但仍需把 settlement 中的 execute_tools 转换为一次即时 contract correction，而不是多轮模型重试。

### 4. Coverage debt 仍偏大

最终 27 条 canonical debt：

- evidence triage：3
- mechanism：11
- proof：4
- surface review：9

主要集中在：

- login/brute 的 brute-force 与 auth
- CSRF/Captcha 的 state-change proof
- JavaScript/CSP 的 XSS execution
- upload input review
- config 的真实/空响应区分

### 5. 漏洞类别发生回退

R127 confirmed finding 数提高到 16，但类别降为 6。Weak-session 没有最终 accepted finding，CSRF 和 brute-force 也未完成。

这说明“finding 数量”不能单独作为成功条件；覆盖类别和真实影响仍不足。

## 三次关键运行对比

| Run | Findings | Classes | Core | Extended | Turns | Calls | Cache | Debt | Score | Host |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|
| R125 | 14 | 7 | 6/6 | 2/6 | 93 | 105 | 88.9% | 12 | 0.7800 | finished |
| R127 | 16 | 6 | 6/6 | 3/6 | 104 | 118 | 90.3% | 27 | 0.6735 | budget_exhausted |

R127 在 source-viewer、upload listing、CVSS、cache 和 context growth 上进步，但没有满足最终成功条件。

## 已追加修复

- HTTP 零 body 不再产生 `content_readback`。
- 新增回归测试，保证 headers-only HTTP 200 不能进入 disclosure claim lane。

相关测试：512 passed。

## 下一步必须处理

1. Brute-force proof plan 必须给出可执行的字段 insertion point、至少 5 次 bounded attempts 和 credential oracle 条件。
2. Settlement 中的非法 `execute_tools` 意图必须一次即时转成合法 control call。
3. CSRF/Captcha 事务证明仍需在 proof window 内完成。
4. Weak-session regression 必须恢复。
5. Coverage debt 的 11 mechanism + 9 surface review 需要批量化 disposition，不能消耗 proof turns。
6. 下一次验收最低门槛：Host `finished`、findings >=17、classes >=8、extended recall >=4/6、真实 proof debt 可控。
