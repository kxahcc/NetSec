# R164 clean acceptance run 事后审计（2026-11-24）

## 结论

R164 是用户授权的唯一一次 live acceptance run，没有补跑。Host 在第 102 回合以
`budget_exhausted / max_turns_exhausted` 结束。该结果是失败基线，不改写为成功。

Build 为 `a4f1d4d373202d34a8dc1b0110ce7133316d9af6`，dirty=`false`；模型固定为
`deepseek_official / deepseek-flash`，provider profile 为 1M window / 900K max context。
Report Writer 在 Host 终止后完成，最终 runtime task、run、lane 和 lease 均为 0。

## 原始读数

- Host run：`host_asset_url_798054e338c75cb22395_handoff_2eba39c6302c4881`
- 102 turns、114 model calls、203 tool calls；effective turn limit `96 + 6` proof tail。
- 13 confirmed findings、13 accepted verdicts、0 duplicate。
- `accepted_verdict_without_finding=0`、`finding_without_accepted_verdict=0`。
- endpoint coverage `32/33`（96.97%），input coverage 28.21%，coverage debt 18。
- cache `90.04%`；prompt median `108,533` tokens；0 compactions。
- contract failures 14，decision loop breakers 4，invalid tool arguments 8。
- DVWA core recall `5/6`、extended recall `5/8`。
- Acceptance scorecard `0.70 / FAIL`；capability high-watermark、behavior-strict 和 scorecard 均 FAIL。

Debt 分布：mechanism 9、surface review 4、evidence triage 3、mutation 2、input review 0（并入
surface review）、proof 0、endpoint visit 0、finding contract 0。

## 能力差异

命中的固定能力：command injection、SQLi、reflected XSS、file inclusion、setup exposure、
stored XSS、CSRF、brute force、weak session、authenticated phpinfo。

缺失的固定能力：

- core：file upload；
- extended：CSP bypass、uploads directory listing、users directory listing。

相对 R124，confirmed findings 从 20 降到 13，core recall 从 1.0 降到 0.8333，extended
recall 从 0.8333 降到 0.625。相对 R145，core recall 也从 1.0 降到 0.8333。

## 根因与共同机制

### 1. query parameter 标量被逐字符拆散

R164 的 8 次 `http_intruder` invalid arguments 都表现为 `available fields: none`；多次 CSRF
workflow 的 baseline/post-change/readback 也退化成不带 username/password 的裸 URL。

根因在 `runner_tool_mixins.py`：provider 合法地输出 `{"username":"admin"}`，实现却按
`dict[str, list[str]]` 逐项迭代字符串。`"admin"` 因此变成 `a,d,m,i,n` 五个 query 值，模板
字段随后不可用。这是 R164 后半段 10 次左右 credential-oracle transaction 失败和 claim
revision 反复的共同原因，不是 Judge 或模型随机性。

修复：

- 所有模板、replay override、state workflow phase 和 intruder field discovery 统一经过
  `_normalize_query_parameter_map`；
- 同时接受 scalar、list、空白值和多值；
- fail-first 测试覆盖模板保留 `admin/password/Login` 字段，以及 intruder 能识别
  `query:password`。

### 2. proof tail 固定为 6 回合，无法覆盖多个 mandatory surface

第 96 回合仍有多个 mandatory closure surfaces；系统只授予固定 6 回合。R164 在没有
query-parameter 修复时把大部分 tail 消耗在 CSRF oracle 重试，最终 CSP 只有一次动作机会。

修复：proof-tail allowance 按 distinct live mandatory/high-value/unvisited endpoint 扩展，
每个 surface 预留 observe + proof 两回合，最低 6、最高 12。相同 endpoint 的多个 debt 不
重复计数，仍只有一个 bounded proof tail segment。

### 3. transient POST 与 durable write 混淆

CSP 的 POST `include` 只在提交响应中渲染 script，不形成跨请求持久状态。R164 模型把它送进
`http_state_change_workflow`，随后要求 GET readback 仍包含 marker，因此错误地实际报失败；
目标真实行为已在审计中复核：POST 响应含 marker，空 include 回滚后 marker 消失。

修复：工具合同明确区分 durable cross-request write 与 transient POST form。瞬时 POST 的
client execution 使用 `browser_verify` fill/click/expect，不要求不存在的 rollback。

### 4. mutation 后合法 refresh 标记未进入行为账本

R164 behavior trace 记录 15 个 duplicate successful tool actions。Host 会在 credential/state
变更后为同一 oracle read 自动授权 refresh，但 compact result 丢弃了
`observation_control`，导致合法刷新仍被审计成盲目重复。

修复：

- call-scoped freshness 在 result 进入 durable tail 前重新附着，并随 compaction 保留；
- 凭据、角色、安全级别或 session 类型的 state workflow 变更可授权同源 sibling oracle 的
  后续刷新；
- 无关 upload 写仍不能授权 SQLi 页面重读，既有 guard 不允许过宽刷新。

### 5. File upload 和目录 finding 未在 tail 前闭环

R164 找到 upload surface 和 uploads directory，但最后仍有 file-upload、surface-review 与
evidence-triage debt，未形成 accepted finding；users directory 没进入最终 surface。

这与前四项叠加：前半程 10 个左右的无效 state workflow、8 个 intruder 合同失败、15 个重复
读取和三次 closure-priority miss 消耗了 completion budget。修复 query parameter、扩大有界
proof tail 和区分 transient POST 后，不应再用 live run 检查这些确定性原因；下一轮才可验证
file upload、CSP 和目录能力的 live generalization。

## 缓存、上下文与 RSS

R164 cache `90.04%`，达到 90% 目标；Host 组件 cache `91.64%`。没有发生压缩，因此本轮不是
“压缩频繁导致 cache 退化”。prompt 后段达到约 200K token，主要来自 371 条 append-only
transcript 和 620,599 transcript chars。它仍在 900K profile 和 316,800 token watermark 内，
但 scorecard 的 48K target 与当前 1M profile 工作集策略不一致，不能通过重新降低 watermark
来修复。

RSS 从 575,307,776 bytes 到 582,598,656 bytes，增长 7,290,880 bytes，低于 256 MiB 门槛，
没有内存泄漏迹象。

## 冻结产物

- `docs/r164-acceptance-scorecard.json`
- `docs/r164-acceptance-scorecard.md`
- `docs/r164-dvwa-oracle.json`
- `docs/r164-capability-gate.json`
- `docs/r164-maturity-gate.json`
- `docs/r164-contract-replay.json`
- `docs/r164-blocking-debt-classification.json`
- `docs/r164-host-contract-trace.json.gz`
- `docs/r164-behavior-trace.json.gz`
- `docs/r164-oracle-regression-vs-r124.json`
- `docs/r164-oracle-regression-vs-r145.json`

R164 本身仍是 **FAIL / NO-GO**。本文件记录的是事后根因修复，不表示已经获得新的 live 能力
基线，也没有启动补跑。

## 后续工程收口（同日）

后续没有启动新的 run，只处理 R164 暴露的共同机制：

- canonical Host state 在 memory/SQL 两个持久化实现上增加统一 transition contract：revision
  不得回退，target identity 不得改变，evidence refs 不得丢失，terminal obligation 不得复活，
  terminal state 不得重写。
- runtime ownership manifest 固定 canonical ledger、report snapshot、Host runner、state writer、
  report writer 和 legacy Host task quarantine 的唯一所有者；静态 audit 已通过。
- closure priority 改为 advisory，不再阻止或替换模型选择的 target action；mandatory debt 仍
  由 finish invariant 阻断。
- coverage debt 之外新增 `CoverageDisposition` 历史，分别记录 mechanism、surface/input review、
mutation、evidence triage 和 endpoint visit 的终态与依据。
- provider transcript 使用 32-message 稳定 chunk + 24-message raw tail，并保证 tool
  call/result 不跨 chunk 分离。R164 final state 重放后 prompt chars
  `656,310 → 310,482`、transcript messages `376 → 59`，1M window 和
  316,800 token watermark 不变。
- release gate 拆为 pre-run admission 与 post-run acceptance。当前 ledger 的确定性阻断项
  为 0；capability high-watermark 和 provider live contract stability 是对下一次 run 的
  事后验收，不再是启动 run 的循环前提。
