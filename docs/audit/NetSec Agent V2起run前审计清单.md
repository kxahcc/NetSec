# NetSec Agent V2 起 run 前审计清单

更新时间：2026-11-22
分支：`phase-r/v2`

这份清单只回答一个问题：是否已经具备启动下一次真实 clean run 的理论条件。
“通过”表示设计、实现和离线合同门已收口，不表示真实能力指标已经达标。

自 2026-11-24 起，live run 的最终准入以 `docs/gates/release-closure-ledger.json`、
`docs/gates/release-capability-baseline.json` 和 `scripts/release_gate.py` 为准。任何
`open_design`、`open_implementation`、`fixed_awaiting_replay` 或
`deferred_with_operator_reason` 条目都会阻断 run；`empirical_pending` 仅表示必须由目标交互
关闭的能力问题，不能豁免确定性缺陷。每次准入结果必须保存为同一构建的
`release-gate` JSON，并与 candidate oracle、replay、scorecard 和 exact package provenance
绑定。

## A. 单一状态真相与不变量

### 质量回归与反过拟合门

- [x] `scripts/runtime_ratchet_gate.py` 将 cache、turn、call、contract failure 和 RSS 纳入
  非退化 ratchet。
- [x] `scripts/release_regression_gate.py` 将全量 unit、guard、deterministic replay、
  frontend typecheck/build 绑定到同一 clean commit，并由 live admission 强制校验。
- [x] `scripts/holdout_gate.py` 统一执行 non-DVWA holdout、ProofPlan、state-change、
  upload observation、body-text 和 benchmark 泄漏守卫。
- [x] `release_gate.py` 在 live admission 和 post-run 模式要求同 commit、干净工作树的
  holdout 报告。
- [x] DVWA capability floor 明确要求 CSRF、CSP bypass 和 upload-directory listing。
- [x] 产品 Python 可执行字符串禁止出现 DVWA 路径、默认凭据和 benchmark 特判。
- [x] 活跃 YAML/JSON 配置值和 `apps/web/src` 前端源码同样禁止 benchmark 路径与凭据，
  YAML 注释不误报。
- [x] 完整说明见 `docs/gates/NetSec Agent V2质量回归与反过拟合门.md`。

- [x] Host turn、obligation、hypothesis、domain ledger、report 使用同一 canonical reducer。
- [x] terminal hypothesis/obligation 不能复活；R111 的 accepted→needs_evidence 序列已由预判别名合并、Judge 后同源闭包和终态守卫三层合同阻断。
- [x] 已 accepted 的 claim 不能用改 evidence refs、报告文字、alias 或 batch 顺序再次开启证明；第二次语义重交进入 obligation-scoped cooldown，且不误伤其它 ready claim。
- [x] revision obligation 是独立新命题，永远绕过 broad-source 的 pre-Judge alias merge；必须获得自己的 Judge verdict 后才可 supersede 原 claim。
- [x] accepted/refuted/closed revision supersede broad source 后，source 只保留 limitation/history，不再继续产生 proof debt。
- [x] accepted verdict 必须有 target-bound evidence refs。
- [x] finding 必须与 verdict、PoC、report fields 一致且去重。
- [x] blocked/not_attempted 不再显示为覆盖完成。
- [x] R110 golden trace 回放 0 不变量违规。
- [x] `/health` 暴露完整 commit、checkout head、启动时间、dirty 状态、dirty 文件数和 worktree/package 摘要；不再允许 `development` + 空 commit 的验收。
- [x] Host state 在运行时冻结 `runtime_build` 与 primary/judge `runtime_model`；scorecard A04 要求 run-time build 存在、干净且与当前服务一致。
- [x] scorecard schema `/2` 把代码与模型身份写入正式 provenance；历史 `/1` 文件只作为旧记录保留。

## B. Coverage 与 settlement

- [x] input review debt 按 endpoint/method/basis 批量化，底层 units 不丢失。
- [x] 成功 endpoint visit 是 discovery observation，不再生成 `visited_without_surface_review` 债务；页面 input、推导 mechanism、显式 blocked review、proof、mutation 和 evidence-triage debt 仍分别保留。
- [x] target review 只由 canonical frontier 关闭，不由首个 finding 关闭。
- [x] settlement 冻结后不能新增不存在的 surface/input judgement。
- [x] partial finish 必须保留真实 blocking/deferred debt。
- [x] 广度调度不是模型输出合同：合法证明动作先继续，连续两次未推进广度后才 bounded deferral；canonical debt 不消失，冷却后重新出现。
- [x] C07/C08 禁止把 pending/blocked Report Writer 当成无活动任务。
- [x] endpoint coverage 使用真实 request method：已完成的 POST/PUT/PATCH 会关闭对应方法表面，不再被兼容用 `visited_endpoints` 误投影成 unvisited GET。

## C. ProofPlan 与证据原子性

- [x] 机制先形成 effect-first ProofPlan，再决定是否 claim-ready。
- [x] required/all 与 one-of evidence 分别判定。
- [x] 未知机制可以声明证据合同；没有合同不能被当作 ready。
- [x] claim-ready 按 evidence_ref 组合判定，不能借用未引用 sibling evidence。
- [x] control/payload 或其它多 ref typed fact 按原子组处理，不能只取一个 ref。
- [x] typed fact 保留 request method；GET 观察不能满足 POST/state-change obligation，method mismatch 在 Judge 前 fail closed。
- [x] staged proof 把“效果证据”和“请求传输”分开：POST 写入/回读可以与 GET 浏览器执行组合，但 POST-only 参数必须存在真实 POST 写入证据；同 URL 的无关 GET 字段不能洗白存储型 sink。
- [x] durable write 支持 write/readback 后、rollback 前的机制中立 `effect_probe`；探针失败仍强制补偿，非法探针在写入前拒绝。
- [x] client-execution 的显式 negative disposition 按 target/parameter 跨 GET/POST 收口；其它机制仍保留 method 边界。
- [x] canonical opportunity 合并后仍保留 ref→fact 与 evidence atom group 映射。
- [x] 未 ready 的 opportunity 只进入 proof work，不进入 claim triage。
- [x] marker/placeholder 反射值不能成为 discovered endpoint；`MARKER` 与 `MARK<n>` 都会被过滤。
- [x] 请求值形成的直接子路径按来源 URL/query provenance 识别为 reflection；合法短路由 `/x` 仍保留为真实 surface。
- [x] transaction 的 baseline/change/readback/rollback 响应按各自 URL/method 归属，nested autoindex/source/setup 证据不能挂到外层写请求。
- [x] 静态 PDF/图片/音视频等链接作为 discovery evidence，不生成 executable endpoint-visit debt。
- [x] capability card 携带证据缺口、preconditions、cleanup、risk boundary、tools 和 Skill refs。
- [x] resource-level accepted/refuted finding 以 target/method 关闭 endpoint observation；空 parameter 只表示它不能关闭具体 input，不再留下假 surface debt。
- [x] model-authored applicability 可以用同一 target/method/parameter、机制和 typed fact/evidence alias 对账 evidence opportunity；tool receipt 或无关机制不能代模型消债。
- [x] `session_cookie` / `session_cookie_security` / `cookie_security` 与 `weak_session` 使用同一 canonical identity；同证据已 accepted 后不会再生成额外 settlement claim triage。
- [x] HTTP intruder 只有在 matched 与 unmatched payload 形成可区分集合、且有 regex/time/boolean semantic flag 时才产生 differential/credential oracle；全 payload 命中只记为 ambiguous repetition。
- [x] stored-XSS state transaction 有 baseline/token、write、readback、browser execution、rollback、same-path absence 的完整合同回归。

## D. Judge 与批量合同

- [x] Judge batch 上限为 2 claim。
- [x] batch 大小按 claim 源数据长度自适应；大 claim 自动退回单条。
- [x] batch 中一条合法、一条格式错误时，合法 row 可独立保留。
- [x] 每条 Judge call 记录 batch size 与 stable-prefix SHA。
- [x] Judge 输出结构错误是有界 repair，不丢弃所有已验证 claim。
- [x] Judge stable prefix 只含静态规则、目标和持久化封存的 append-only evidence checkpoints；未封存事实只进入 claim-specific tail，typed fact prune 不会改写缓存锚点。
- [x] 被 Judge 指出“核心成立但影响过宽”的 finding 会转成一次性的窄 revision requirement；再次失败后留下明确 limitation，不无限重提。
- [x] terminal obligation 不可被 resubmission 回填证据；同表面/类别出现新证据或更强 claim 时创建新的 revision 并送 Judge。
- [x] resource-retargeted finding 通过 `verdict_id` 与原始 verdict 对齐；strict replay 不再把 uploads/user 资源重定向误报为丢 finding。
- [ ] 真实 run 验证 Judge batching 后调用数、cache 与 completion 是否改善。

## E. 重复动作与工具合同

- [x] 相同 action + ledger 无进展时不重复执行。
- [x] 同一 provider batch 内完全相同的 typed action 只执行一次；不同参数、不同工具和后续显式刷新不受影响。
- [x] 已成功 action 再出现时提前断路。
- [x] provider 返回 `execute_tools` 但无 native call 时进入有界恢复；重复缺失进入 settlement，第三次以 truthful partial 收口，不伪装成功。
- [x] intentional_refresh=true 是有界刷新出口。
- [x] curl/browser durable mutation 的 resident schema 明确要求 state-change workflow。
- [x] tool 参数错误不会被当作漏洞证据。
- [x] state-change 的 change/rollback/readback 必须有内容断言；HTTP 200 本身不再证明服务端发生了写入。
- [x] native `submit_claims` schema 对 reason、claim、evidence refs 和 report fields 有输出边界，避免 provider 截断后变成非法 JSON。
- [x] `record_state` 的 native schema 支持独立、有界的 `source_usage`；来源归因可以作为一等 typed state 落账，不再只能藏在 claim 中。
- [x] `http_intruder` 接受 provider 常见 payload 编码，并把裸字段/错误 location 映射到已观测的真实 form/query/header 字段；错误回执列出实际 insertion points 和 payload count。
- [x] file-upload claim 前必须真实 `resource_read` 上传事务 artifact；Claim Compiler 会返回 `read_claim_evidence_artifact`，并拒绝无命令执行证据的 RCE 超范围 claim。
- [x] CSRF password-change 由 state-changing semantic debt 和 closure-priority gate 持续前置，必须完成 baseline/change/readback/rollback 后再 claim。
- [ ] 新 clean run 验证 artifact gate 被 Agent 实际执行，upload 和 CSRF 均形成 Judge-accepted finding。

## F. 上下文、缓存与成本

- [x] current typed workboard 是唯一动态状态。
- [x] 只保留一个历史 workboard cache anchor。
- [x] replay anchor 只持久化一次；后续动态状态只走 typed workboard 尾部，不再每回合复制新 context。
- [x] 动态 workboard、tool arguments、decision reason 与历史 summary 均有硬上限。
- [x] 不通过压低 transcript 水位换取表面 prompt 缩小；compaction prefix rewrite 优先优化。R111 的 Host system/scope/tools SHA 全程各只有 1 个版本。
- [x] 回放按 Host/Judge/Web 组件拆分 prompt/cache/completion/duration。
- [x] Report Writer component JSON 接受首个完整对象；合法 JSON 后附额外文字不再丢弃整段。
- [x] Report Writer 在模型正文失败时生成完整 deterministic results/audit fallback，并标记 `narrative_source=deterministic_fallback`。
- [x] Report Writer watermark 排除 `agent_framework.graph_run` 与 `agent_framework.service_handler_*` 自身 plumbing；R135 首份报告完成后因这两类事件重复运行的问题已由回归固定。
- [ ] 新 clean run 验证 fallback report 持久化、Report Writer visibility task 关闭且报告与 ledger 一致。
- [ ] 真实 run 验证 Host cache、Judge cache 和 prompt median。R111 为 Host 84.40%、Judge 27.02%、prompt median 50,357；Judge checkpoint 与 terminal guard 修复尚未进入真实 run。
- [x] transcript ceiling 保持 900K profile 316.8K / 1M profile 320K 的 cache-safe watermark，压缩目标比例 25%；95K/105K 实验已撤回。

## G. Skills、Knowledge、MCP 与能力选择

- [x] 能力选择由 missing evidence、preconditions 和 capability card 驱动。
- [x] dependency 证据缺口可路由到 CVE/knowledge 能力。
- [x] browser execution、state-change cleanup、upload cleanup 有明确能力边界。
- [x] 不强制固定漏洞类矩阵，也不强制每个目标调用 MCP。
- [x] 已加载 Skill/Knowledge/MCP 但尚未归因时，工作板明确显示 `source_attribution_pending` 与 `claim_id=session` 的处理方式；系统不自动把来源写成“已使用”。
- [ ] 真实 run 验证 Skill/Knowledge/MCP 是否在合适证据缺口下实际使用并正确归因。

## H. Runtime 退役与执行权威

- [x] legacy execution kernel、legacy orchestrator、legacy host-stage graph 物理退役。
- [x] 单一 graph/单一 Host owner/单一 lease 语义 guard 通过。
- [x] 通用 message trimming 由 LangChain SDK 承担。
- [x] 安全语义、scope、proof/evidence contract 留在领域层。
- [x] 不再存在第二套生产执行入口。
- [x] `services/` 与 `scripts/` 均禁止导入已退役 workspace/runtime 模块；遗留的不可运行等价性脚本已删除。
- [x] Kali 启动脚本只接受 clean checkout，使用完整 HEAD 作为 build identity；untracked/tracked 修改都会阻止启动。
- [x] `ensure_control_plane.sh` 不再把陈旧进程当成健康服务：运行 build 与当前 HEAD 不一致时拒绝通过。

## I. 报告与验收

- [x] Report Writer pending/blocked 是一等运行指标。
- [x] scorecard 等待 active writer，并把 pending/blocked 作为失败。
- [x] 报告来源必须是当前 ledger snapshot。
- [x] R110 findings/turns/calls/cache/prompt/debt/contract failures 已形成回归 ratchet。
- [x] R111 的 14→7 findings、core recall 100%→50%、Judge prefix 13 次变化和 terminal resurrection 已形成失败回归样本，不作为新基线。
- [ ] 真实 run 验证最终报告能正常 final，而不是仅 truthful partial。

## J. 分层收敛门与止环规则

目标不是“某次 run 完全没有新现象”，而是把失败发生的位置逐层前移，并禁止同一个根因再次进入完整 run。

### G0：基线冻结

- [x] 每个失败 run 原样保存 trace、scorecard、oracle 和事件流水。
- [x] 修复不得改写历史失败结果，也不得降低 oracle 或 acceptance threshold。
- [x] R135 build `eab61097427c` 与其 15 findings / 23 debt 作为能力与状态回归基线。

### G1：确定性与故障注入门

- [x] 固化 R135 sanitized behavior trace，保留模型决策、工具 receipt、Judge、settlement 和 Report Writer 事件，不保存原始响应正文。
- [x] 行为审计能识别 R135 历史失败形态：全 payload 命中、重复成功工具动作、settlement 重开、Report Writer 自身 plumbing 重触发。
- [x] `docs/history/runs/r135-g1-fault-matrix.json` 把 11 类历史失败映射到 20 个当前代码 fail-first 回归测试。
- [x] Host state 新增 sanitized `decision_journal`，未来 run 可保留完整模型决策、tool calls、claims 和 record_state 输入，不依赖被截断的 transcript。
- [x] R135 的 70 个 execute_tools 决策已用当前 Host validator 重放，当前代码识别并抑制同一 batch 的重复动作。
- [ ] R135 历史 trace 的 claims/record_state 原始文本已被旧版截断，无法恢复完整历史 turn 重放；该限制只影响旧 trace，新 build 由 decision journal 消除。
- [x] 故障注入至少覆盖：全 payload 命中、工具参数字段漂移、重复 native/non-native tool call、malformed JSON、provider timeout、settlement `needs_evidence`、终态复活、POST/GET 方法错配、Report Writer 自身 plumbing 触发。
- [ ] G1 必须满足：`violations=[]`、已知根因复现数 `0`、不可恢复合同错误 `0`、事件幂等冲突 `0`。
- [ ] 所有修复必须有 fail-first 回归；没有先失败的测试，不能标记为收口。

### G2：窄范围真实能力门

不启动完整 Agent run，只对真实 DVWA 执行可独立清理的机制事务：

- [x] stored XSS：baseline/token、写入、readback、browser execution、rollback、same-path absence。
- [x] brute force：真实有效凭据与非有效控制形成语义差分，且全命中不能被判为 oracle。
- [x] upload：写入、访问、删除、父目录状态恢复。
- [x] CSRF：无 token 判定、状态变更、readback、rollback。
- [ ] Report Writer：同一 content watermark 只运行一次，final/partial 必须与 canonical ledger 一致。
- [ ] G2 每次结束必须确认 uploads 为空、账户状态恢复、无 active task/lease/session。

### G3：单次完整 clean run

- [ ] 只有 G1/G2 全绿后才能启动；完整 run 不是调试器。
- [ ] 一次 run 结束后先做失败分类和 trace replay，不立即启动下一次 run。
- [ ] 能力 ratchet：findings、core/extended recall、证据绑定、重复率和 endpoint coverage 不得低于冻结基线。
- [ ] 效率 ratchet：turns、model calls、prompt median、cache、contract failures 必须相对基线改善或至少不退化。
- [ ] 终态必须是自然 `finished` 或有明确外因的 `target_unreachable/provider_failure`；`budget_exhausted`、空转 settlement 和残留 lease 均为阻断。
- [ ] 同一个确定性根因第二次出现，视为 G1 设计失败，停止 live run 并回到故障注入层。

### 当前门状态

- G0：完成。
- G1：当前 build 完成；behavior trace、decision journal、execute_tools 重放、failure signature audit、fault matrix 与 G1 门命令均通过。R135 旧 trace 因当时 transcript 截断，claims/record_state 无法事后恢复，作为只读历史限制保留，不再阻断新 build 的 G2。
- G2：四项机制真实事务验收通过；证据见 `docs/g2-mechanism-acceptance.json`。Report Writer 仍以单元/Judge 合同门为准。
- G3：阻断，禁止启动。

R141 执行后更新：

- G3 唯一 clean run 已执行，Host 因 `unknown_terminal_evidence` 失败；本轮未启动第二轮。
- unknown evidence ref 已在 Judge 前 fail closed，并有 R141 失败回归。
- G3 重新阻断，待修复 build 部署并通过 replay 后再申请下一次唯一 run。

## 起 run 结论

本地实现门已重新通过：

- 最终 `tests/unit` 全量：`4279 passed, 4 skipped`。
- guard：`166 passed`；受影响 Host/context/worker/ledger/dialect 聚合：`526 passed`。
- Ruff、Python compileall、`git diff --check`、前端 i18n contract 与 TypeScript typecheck 通过。
- R110 strict replay：14 findings、`invariants_pass=true`、`baseline_failures=[]`。
- R112 历史 trace 保留原始失败；修复由 fail-first 合同测试与当前代码回归证明，不改写历史。
- Kali 已按提交 blob 同步 13 个文件并校验 hash；远端定向回归 `539 passed`。控制面已重启，
  worker running，active host/run/lane、claimed task 均为 0，`has_ready=false`。
- DVWA preflight 通过，活动 lease 为 0；工具 preflight `PASS=19 FAIL=0`，browser driver
  可用，upload 目录为空。
- Kali 运行时源码/配置全量比对：342 个文件与本地提交 blob 一致，`missing=0 / mismatch=0 / extras=0`。

R112 clean run 仍作为失败基线保留：Host 在 turn 88 以
`contract_repair_exhausted / coverage_contract_repair_exhausted` 结束，核心 recall 5/6、
confirmed 11。对应故障链已经修复：no-call 有界恢复、staged POST/GET proof、重复动作
fingerprint、weak-session 语义去重、强证据 candidate promotion、单 replay anchor、Judge
observation 口径以及 UI/策略合同均已通过回归。

当前状态是“离线实现门通过，真实能力尚未重新验收”。下一次只允许启动一次干净 acceptance run；
只有 findings 不低于 R110、core recall 回到 100%、证据绑定和终态不退化，且缓存、prompt、
contract failure 与运行成本满足 ratchet，才能宣称本轮能力修复完成。

R113 已执行并暴露新的失败：Host 正常结束、cache 90.9%，但 findings 13、core recall
83.33%、prompt median 97.8K、contract failures 21，Report Writer 因内部标识符泄漏进入
deferred。对应问题已修复并通过 `4285 passed` 与 guard `166 passed`；Kali 已完成部署，
R113 报告重生成实际成功，`report_pending=false`。但新合同尚未经过新 Host run 验证，
且 R113 仍只有 13 findings / core recall 83.33%，当前判定仍为 **NO-GO**，需要下一次
干净验收 run 验证 setup、upload-listing、上下文水位和整体 recall。

R114 随后验证了报告和工具修复，但又暴露 target-review 终态复活与 breadth-repair 合同冲突，
导致 Host 在 turn 66 以 `contract_repair_exhausted` 结束、仅 8 findings。两个冲突已修复并通过
Host 聚合 `501 passed`，但尚未经新 run 验证，因此仍为 **NO-GO**。

R115 随后恢复为 succeeded / finished，得到 23 unique confirmed findings、9 classes、
evidence binding 100%、cache 85.02%，但 core recall 仍只有 83.33%，turns/calls 为
111/123，prompt median 62,678。直接根因是一个 accepted revision 在 turn 88–103 被语义
重交 16 次，以及 12 次 breadth scheduling miss 被错误计为 contract failure。

对应合同已修复：

- 终态重交使用 resolved obligation + class/target/method/parameter 语义指纹；
  cooldown 绑定具体 obligation，允许其它真实 claim 继续。
- 第一次终态重交会返回 unresolved mechanisms、evidence shape 和 candidate tools，
  强制把后续注意力转向真实 proof frontier；upload 等未执行机制不再被 claim repair 淹没。
- `coverage_lane_starvation_ignored` contract repair 路径已删除；合法工具动作先继续，
  两次广度 miss 后仅做 bounded deferral，canonical debt 保留。
- R115 结束后 Host run 已终态，active task/lease/report writer 为 0；DVWA
  `admin/password` 仍可登录，`/hackable/uploads/` 为空，没有遗留 R115 上传文件。

最新实现门为 `tests/unit` `4286 passed, 4 skipped`、guard `166 passed`、最新 Host/context/
coverage/proof/replay 聚合 `444 passed`，R110 strict replay 仍为 14 findings 且无合同违规。
当前结论是 **GO for one clean acceptance run**，但只有在真实 run 中验证 turns/calls、
prompt median 和 core recall 不再回退后，才能重新宣称完成。

R116 实测后系统重新回到 **NO-GO**。正面结果是 Host 自然 finished、upload 被真实证明且
5/5 durable mutations cleanup verified；turns/calls 从 R115 的 111/123 降到 103/115，
prompt median 从 62,678 降到 56,279，Report Writer 最终完成。能力仍不足：findings 为
14、core recall 83.33%、extended recall 50%、score 0.7188，仍有 H05/H07/H04/cache 与
Skill/Knowledge attribution 失败。

R116 暴露的关键合同错误已经修复：

- narrow revision 曾被 pre-Judge alias gate 合并回 broad source，实际没有到达 Judge；
  authenticated File Inclusion 和 source-viewer traversal 因此丢失。revision 现在强制独立判定。
- CSP 反射 marker 曾生成 fake endpoint `/vulnerabilities/csp/MYCSPMARK8`；`MARK<n>` placeholder
  现在被过滤。
- claim repair 的 native schema 已限制 reason、claim、evidence refs 和 report fields 的长度，
  减少长参数被 provider 截断成非法 JSON。
- Report Writer 的“没有判定：已确认 14 条结论”误判已修复，报告随后成功重生成。

最新 Host/worker/tool/ledger/report/context/coverage/replay 聚合 `591 passed`；全量门为
`4296 passed, 4 skipped`、guard `166 passed`。下一次真实 run 需要先验证
revision 修复能把 FI/source-viewer 证据送进独立 Judge，并继续处理 coverage debt 与真实
发现数量；在这些指标达标前不得宣称成熟。

R116 之后的二次根因收口又完成了四项通用修正：

- applicability 负向处置现在能消费同一 surface 的 evidence triage；R116 的
  `view_help.php` 假 triage debt 已由当前 reducer 消除。
- Judge 对 broad hypothesis 的 refuted 终态会关闭其镜像 legacy obligation；独立 narrower
  revision 仍保留自己的 proof debt，不能借 source 全量通过。
- 成功访问不再产生逐 URL/逐 cohort 的 surface-review 作业；静态媒体、resource-level
  finding 和已清理位置也不会制造伪 review debt。R116 历史状态重算后只保留 4 条真实
  traversal/XSS 未终态项。
- `record_state` 已能登记独立来源归因；native context 不再因错误字段名把可用审查批量压成
  1 条，settlement projection 和大 batch 的键名已经统一。

当前 Host/context/worker/domain/coverage/replay/session/adaptor 与可复现性相关聚合为
`657 passed`，guard `166 passed`，全量 unit 为 `4312 passed, 4 skipped`。R110 strict replay
仍无 invariant violation。R116 的能力结果仍不能倒推为成熟，下一步真实 run 仍需验证
FI/source-viewer revision、stored-XSS transaction probe、Skill/Knowledge 归因、finding
数量和成本指标。

R117 已从 clean package `b911defaf` 完成一次真实 run。A04 provenance、Host 生命周期、
证据绑定、target cleanup 和报告生命周期通过；能力门仍为 **NO-GO**。R117 只用于暴露和
归因，不重复启动第二轮 run。

R117 七项通用合同已在后续代码中收口：共享 surface identity、multi-status workflow
normalization、mutation 前 cookie-path 预检、event-backed Skill attribution、一次有界
Judge evidence tail、append-only transcript runway、以及按 endpoint/method 批量的 input
review + typed hard gate。对应 Host/tool/context/source/replay 定向回归均通过，R117 strict
replay 仍为 `invariants_pass=true`。

这不等于能力 GO：历史3条 mutation debt 仍需要真实恢复证据，6次 invalid arguments、12次
contract repair、duplicate ratio 和业务覆盖率的改善仍未被新 run 验证。下一次 run 应按新的
acceptance ratchet 检查，而不是回退到 `b911defaf` 的历史结果。

R118 已按 clean package `ed769e329` 完成一次完整验收。正面结果：Host/Report Writer 自然
终态、0 active lease、0 duplicate finding、evidence binding 100%、cache 90.52%、0
transcript compaction、duplicate tool ratio 8.9%，H03/H04/D03 均清零。能力门仍为
**NO-GO**：12 findings、core recall 66.67%，FI 与 setup exposure 虽已有强证据但被过宽
claim / 缺失 auth provenance 阻断；prompt median 109.8K。下一轮前必须先处理 R118 台账
列出的五类根因。

R118 后的离线收口已经完成：typed HTTP auth provenance、最小 claim 修复语义、client-side
mechanism family 去重、resource-level applicability 规范化、no-source 哨兵处理。该阶段还曾把
900K profile 的 transcript 水位降到约 126.7K；R119 实测触发 2 次 compaction、cache 降到
80.8%，因此已经回退到实测 cache-safe 的 316.8K/40% runway。R119 曾开启一次 coverage
completion tail；实测没有减少 debt，反而增加合同修复和无效轮次，因此该机制已经撤销，恢复
到 truthful partial finish。对应受影响回归 `497 + 121 passed`，尚未用新真实 run 验证能力提升。

R119 实测未通过：score `0.7653`，13 findings，core recall 83.33%，extended recall 16.67%；
FI/setup/stored-XSS 成功，但 file upload 与 weak-session 回归缺失，contract repairs 升至 27，
cache 降至 80.8%。strict replay 还发现 terminal obligation resurrection 和 duplicate-turn
projection。当前重新回到 **NO-GO**，不得进入 benchmark。R119 后的离线修复已经阻止终态
revision 复活、把相同 snapshot 幂等去重并修正同 turn replay 语义、撤销 completion tail、
恢复 cache-safe 水位，同时修复共享 artifact 跨机制消费和 upload readback 目标绑定；这些
合同回归通过后仍需下一次 clean run 验证真实能力。

R120 clean run 已完成：严格 replay 全绿，16 findings / 8 classes，cache 90.79%，但 Host 因 coverage 未完全收口以 `budget_exhausted` 结束。离线下已撤销 proof-tail 续段，允许同 target 更强证据升级旧 opportunity，阻止 browser 结构性自证，恢复 GET/HEAD 复用，将 raw mutation 标为 policy block，并允许 settlement 对未审查的既有单元做只读 disposition。R121 起跑前必须重新打包、远端验证并只执行一次新的 clean run。

R134 后新增起 run 前门：

- [x] `host:port/path` 的 scope/endpoint 解析与错误端口反例均通过。
- [x] upload readback / transaction payload 都能推导父目录探测面，并保持 blocking priority。
- [x] unknown effect 不被 oracle 或固定类别强制归类；claim-ready evidence 生成可编辑候选。
- [x] closure gate 连续 miss 不再产生无工具空转，且阻断信息包含 proof lane/tool/precondition。
- [x] mandatory state-changing debt 在 settlement 前获得一次有界 proof tail。
- [x] terminal surface 重放和资源级 disposition name 均幂等/归一，不再整批合同失败。
- [x] auth claim 自动复用同 origin 的 login/session evidence。
- [x] mutation cleanup 必须具备 baseline、rollback、同路径 readback 和 restoration proof。
- [x] coverage debt 在 hard context projection 中受保护，不再被 prompt 压缩静默删除。

在本次起 run 前复核中，R119 剩余的代码层缺口也已完成收口：Host event 使用确定性 ID 并由 memory/SQL store 做持久幂等；同 ID 冲突拒绝；evidence gap 不再伪装成 JSON/合同失败；工具调用在进入 Target Gateway 前使用 registry 的唯一 JSON Schema 规范化与校验。当前进入 run 的门槛不再是继续补已知实现，而是这些合同门全绿后，用一次 clean run 验证真实数据面能力。

R141 后新增起 run 前门（仍未全部满足）：

- [x] R141 `unknown_terminal_evidence` 使用原始 trace 做 fail-first golden replay。
- [x] path traversal 拒绝 reflection-only `http_differential`。
- [x] diagnostic surface 可进入 info-disclosure claim-ready 候选。
- [x] unauthenticated disclosure claim 必须引用 anonymous 请求证据。
- [x] POST XSS proof plan 提供 fill/click 表单执行模板。
- [x] state-change assertion 使用完整响应 assertion result，不受 preview 截断影响。
- [x] 同批次 refresh 只读请求仍做去重；跨回合显式 refresh 保留。
- [x] 独立执行 oracle 验证 `/hackable/users/` anonymous listing。
- [x] 独立执行 oracle 验证 authenticated phpinfo diagnostic exposure。
- [x] 独立执行 oracle 验证 CSP POST execution：真实 Chromium 记录目标 origin alert。
- [x] 修正 `source-viewer-traversal` oracle：改用 CSP、匿名 users listing、authenticated
  phpinfo 三个独立验证项；selector 回显不再计为 traversal。
- [x] 上述 oracle 修正后重跑全量受影响回归、replay 和 clean package 验证；
  r145 package strict verification 与远端 affected suite 均通过。

独立 oracle 项均已通过；全量回归、replay 与 clean package 验证已完成，最终证据见下节的
R145 pre-run gate。

R143 后补充审计：

- [x] weak-session Judge shape 与 Host proof lane 对齐：script access / replay / fixation。
- [x] stored-XSS cross-user 超范围 claim 在 Judge 前阻断并给出收窄原因。
- [x] setup/directory 机会保存并优先投影 anonymous evidence auth provenance。
- [x] POST client-execution proof frontier 提供 browser fill/click contract。
- [x] candidate claim 自带保守 report fields，避免 PoC marker 与 impact 漂移。
- [x] raw-call argument fingerprint 不再被 secret redaction 覆盖。
- [x] R143 golden replay 固化 lifecycle、8 findings、25 debt 和 duplicate metric。
- [x] accepted verdict 与覆盖 missing 的旧 revision 分离；accepted+missing 在 finding 前 fail closed。
- [x] setup/diagnostic 使用响应结构识别，不要求产品专属按钮文案；对应事实保持 durable。
- [x] 已观察目录索引派生同源 child directory discovery，响应而非 URL 名决定是否暴露。
- [x] settlement 允许 governed `resource_read` 读取本次 run 已创建的 artifact，仍禁止新 probe/mutation。
- [x] R124/R141 历史能力门固化为回归测试；R143 不得成为新 baseline。
- [x] `/hackable` -> child directory discovery 与 CSP/JavaScript/XSS-D 真实浏览器执行已通过；
  证据见 `docs/history/runs/r145-pre-run-mechanism-acceptance.json`。
- [x] 104 turns / 113 calls / 116K prompt 的成本回退已归因：动态 workboard 仅约 18K chars，
  append-only transcript 最大 688K chars；证据见 `docs/history/runs/r145-prompt-cost-attribution.json`。
- [x] 超大动态 guidance 在历史中只保留 kind/instruction/counts；typed workboard 保留完整当前行，
  且未降低 316.8K/320K watermark。
- [x] context metrics 增加 transcript 字符的 role/kind 归因，下一轮可直接验证成本改善。
- [x] 上述回归与 release package 全绿后才可再次起 run。

R145 最终起 run 前门：

- [x] 最终 build `cb4be6cf8` 的 exact package 通过 `verify-v2-package.sh --strict-clean`。
- [x] 同一 package 在 Kali 的 affected Host/ledger/context/replay/capability gates 为 `596 passed`。
- [x] `/health` 报告 commit `cb4be6cf8e0c2a92db19e3e5bea5f09cf68efcbd`、dirty=false、
  package SHA `6827fd070f3d3343f09cefa264a83fe78b056b4d8cfbf73e530c17d6dd423e7c`。
- [x] embedded worker 为 running，active runs/lanes/leased tasks/ready work 均为 0。
- [x] DVWA preflight 通过：Kali→target login 200、真实表单登录建立、scratch engagement 清理后
  active task/lease 为 0。
- [x] 最终全量 unit `4480 passed, 4 skipped`、guard `170 passed`、受影响集 `510 passed`。
- [x] 窄范围真实机制与成本归因证据已保存。

清单中仍有若干 `[ ]` 项明确属于“新 clean run 的验收观察项”，不是起 run 前的实现缺口。
截至最终复核，**GO for one clean acceptance run**；只允许执行一次，结束后先 replay/归因，
不得把 live run 当调试器。

R145 已执行且未再启动第二轮。结果证明前门可运行，但能力门未通过：16 findings、8 classes、
core 6/6、extended 5/8、evidence binding 100%、endpoint coverage 91.67%、cache 86.49%、
110 turns、122 calls、17 blocking debt，报告 truthful partial，scorecard `0.78 / FAIL`。
缺失 oracle 能力为 stored XSS、brute force、CSP POST；相对 R124 的 20 findings 和
R124/R141 的 extended recall 均回退。

run 后已关闭三个直接实现根因：JSON-string browser action double encoding、后续 cleanup
证据未及时 reconcile、跨回合 successful action 未被 no-progress breaker 捕获。全量 unit
`4485 passed, 4 skipped`、guard `170 passed`、受影响回归 `549 passed`。这些是 post-run
修复，未经过新 live run 验证。

当前重新回到 **NO-GO**。下一轮之前必须完成：stored-XSS fix 的离线 golden/真实机制复验；
CSP POST late-run route；brute bounded repetition；17 debt 的通用收敛；context/turn/call
效率门；最终 package 与远端回归。详见 `docs/history/runs/r145-after-action.md`。

## R145 后第二轮起 run 前复核（2026-11-22）

- [x] JSON-string browser action 在 Host 归一化与 helper 边界均可解析；真实 Chromium 完成
  `fill → click → expect` 且 marker 实际执行。
- [x] stale successful action 使用 run 级 `read_receipts` 识别，不再受 64 条 recent-result
  窗口淘汰影响；合法登录、事务、非只读 HTTP 和浏览器 click 后的重读白名单有回归。
- [x] POST CSP 与 GET/DOM XSS proof frontier 都给出可执行 browser action contract。
- [x] brute-force 合同要求 `credential_accepted + bounded_repetition_observation`，并从
  `rate_limit_absence` / `credential_validity_oracle` 中至少满足一项；throttle/lockout 会阻断。
- [x] 模型声明 documented/configured/known default credential 时，成功登录只生成
  `default_credentials` triage opportunity，不越过 Judge 自动成为 finding。
- [x] XSS/brute-force/auth 高价值 proof debt 在 proof limit 前获得一次 6 回合 bounded tail。
- [x] Skill/Knowledge/MCP 使用后，settlement finish 最多纠正一次 session source attribution；
  第二次仍缺失时保持 truthful partial，不无限 repair。
- [x] 非 DVWA holdout 覆盖 unknown class 和 late-run GET observation → POST browser proof。
- [x] 全量 unit `4498 passed, 4 skipped`；guard `170 passed`；R145 replay 22 passed；
  capability/oracle 19 passed；affected aggregation 625 passed。
- [x] Ruff、compileall、diff check、Web typecheck/build/i18n/bundle gates 通过。
- [x] exact clean package `b71e76eea` 构建，archive SHA256
  `9a9282aba7712a03b86ada79c9aa6dd9faf61b2b56f8cdef8f707226521af89e`；
  sidecar/SBOM/strict-clean 校验通过（41 paths、405 components）。
- [x] Kali 部署同一 package 后 affected regression `625 passed`，`/health` build identity
  `b71e76eead21`、dirty=false、embedded worker running、active run/lane/claimed/ready 均为 0。
- [x] DVWA preflight：Kali→target 200、真实表单登录建立、scratch engagement 清理通过；
  target reset 到 `admin/password`、认证后 uploads `upload_entries=0`；tool preflight
  `PASS=19 FAIL=0`，Playwright/Chromium 可用。

当前状态：**GO for one clean acceptance run**（仅一次）。包与部署见
`docs/audit/NetSec Agent V2成熟度整改台账.md` 的 “Exact package 与 Kali 门”。

## R146 验收结果与再次收口门（2026-11-22）

- [x] 唯一 clean acceptance run 已执行：`eng_r146_dvwa_20261122`，build `b71e76eea`。
- [x] 结果冻结：12 findings、7 classes、core 6/6、extended 2/8、evidence binding 100%、
  endpoint coverage 95.65%、cache 88.37%、102 turns / 117 calls、26 debt、score `0.6633 / FAIL`。
- [x] 确认 Host 的 `target_unreachable` 是 false positive：turn 94/98 的 `browser_verify`
  `Page.fill` timeout 被错误归为网络 outage；run 后 Windows/Kali 访问 target 均为 HTTP 200。
- [x] false unreachable 分类、case-only input alias、sibling browser `expect`、directory finding
  resource retarget 四个确定性根因已实现修复并有 fail-first 回归。
- [x] action failure 现在返回结构化 repair facts；Host 在 volatile tail 注入去重后的
  `action_reflexion_required`，重复失败 shape 会先被阻断，成功修复后清除；
  system/scope stable hashes 和 transcript watermark 不改。
- [x] R146 scorecard、oracle、strict replay 与 host/behavior trace 已归档为失败基线。
- [x] 全量 unit `4503 passed, 4 skipped`；guard `170 passed`；R146 golden replay 与 oracle gates 通过。
- [x] exact package `958815f95` 重建并通过 strict-clean；Kali 同包 affected suite `694 passed`。
- [x] 服务 `/health` 绑定 `958815f95333`，dirty=false、worker running、active workload 全 0。
- [x] DVWA reset 到 `admin/password`，认证后 uploads `upload_entries=0`。

当前状态：**技术门 GO for a new single acceptance run, awaiting operator authorization**。
R146 本身仍是失败验收；本轮没有启动第二次 live run。

最终跨域审计结论见 `docs/audit/NetSec Agent V2全面收口审计-2026-11-22.md`：实现门 GO，
不足项集中在尚未由新 live run 验证的 recall、coverage 收敛、prompt/cache 成本和 reflexion 实战效果。

## R147 验收结果与再次收口门（2026-11-22）

- [x] 唯一 clean acceptance run 已执行：`eng_r147_dvwa_20261122`，build `ded8cb012`。
- [x] 结果冻结：6 findings、3 classes、core 3/6、extended 1/8、evidence binding 100%、
  endpoint coverage 82.5%、cache 77.43%、22 canonical turns / 26 Host calls、28 debt、
  score `0.6837 / FAIL`。
- [x] 确认终止根因是 shell URL template `127.0.0.1:9100$u` 触发 lazy `parsed.port` 异常，
  不是 target unreachable 或模型工具选择错误。
- [x] `_origin_key()` 与 `_canonical_endpoint()` 的畸形端口 fail-first 回归通过；非法模板既不
  杀死 Host session，也不进入 surface/coverage。
- [x] Intake Router 的同类 `urlsplit(...).port` 风险有独立 fail-first 回归；只丢弃畸形 URL hint，
  保留同一消息中的合法 IP/端口事实。
- [x] report projection 的旧 snapshot 覆盖新 workboard 缺陷有 fail-first 回归；最新 Host
  workboard 重新成为唯一读数来源。
- [x] R147 scorecard、oracle、strict replay、host/behavior trace 已归档；旧 scorecard 的
  17/21 读数作为历史 bug 保留，不改写失败结果。
- [x] Report Writer 仅运行一次并完成；终态无 active task/lease；uploads 为空。
- [x] 冻结源码验证：全量 unit `4519 passed, 4 skipped`、guard `170 passed`、受影响聚合
  `673 passed`；Ruff/compileall/diff check 通过。

当前状态：**NO-GO for another live run**。必须先完成冻结源码后的全量 unit/guard、affected
aggregation、Ruff/compileall、exact package、Kali 同包回归和 DVWA preflight；之后仍须 operator
单独授权唯一一次新 clean run。R147 的缺失 oracle 项主要是早期 crash 造成的未到覆盖，不得写成
能力已证明或已否定。

报告层追加收口：

- [x] 每个 Host run 输出 `execution_integrity`：终态、精确原因、失败归属、安全分类和 target-impact IDs。
- [x] 普通 accepted finding 不再硬编码为 `l5_impact`；只有真实影响类 effect 才进入 L5/核心影响统计。
- [x] Report Writer 的 dossier、prompt 与 required sections 强制区分内部执行失败和目标漏洞。
- [x] 真实目标不可用/完整性破坏仍须 evidence-bound accepted finding，即使 Host 随后失败也保留。
- [x] 中文 Markdown、摘要、执行摘要、脱敏与多 Host-run 目标关联均有 fail-first 回归。
- [x] `dos` / `integrity_impact` 已进入 canonical class/effect、后端标签、前端 vocabulary 和中英文 locale。
- [x] exact package `c35c601d6b0b` strict-clean 通过；Kali 同包 affected suite `146 passed`，
  `/health` dirty=false、active workload 全 0，DVWA preflight 通过。

## R148 验收结果（NO-GO）

- [x] 唯一 R148 run 已执行并自然 `finished`：13 findings、8 classes、core 5/6、
  extended 2/8、evidence 100%、endpoint 91.49%、cache 87.56%、115 turns / 131 Host calls、
  27 debt、score `0.7041 / FAIL`。
- [x] Results Writer 缺失执行完整性 section 的 batched-path 缺陷已 fail-first 修复。
- [x] terminal closure active lease 泄漏已 fail-first 修复；R148 遗留 lease 已清理。
- [x] claim class 与 structured CWE 冲突现在进入 repair，不再允许 xss 承载 CWE-1004。
- [x] 修复后冻结源码：unit `4522 passed, 4 skipped`、guard `170 passed`、affected
  Host/Writer/scheduler/daemon 聚合 `549 passed`；静态检查通过。
- [x] 修复 build `757e94c88763` exact package strict-clean 通过；Kali r155 同包
  affected suite `549 passed`，服务 clean、active workload 全 0。
- [ ] claim/settlement/coverage 效率未达标：31 contract failures、24 workflow corrections、
  18 repeated artifact reads、9 duplicate actions、2 settlement windows。
- [ ] setup exposure、CSRF、CSP、authenticated phpinfo 和目录 findings 未形成最终 finding。

当前仍为 **NO-GO for another live run**。先离线收口 claim/settlement 与覆盖效率，再做唯一一次新验收。

### 最终环境审计（NO-GO）

- [ ] 恢复批准的 `deepseek_official / deepseek-flash` provider、secret 和 1M context / 900K target
  profile；当前 r154 为 `deepseek-v4-pro / configured=false / waiting_for_model`，且 host context
  回退到 `131072 / 117964`。
- [ ] 明确选择 clean-state 或共享/迁移 data root；当前新 release 使用新 SQLite，
  `/engagements` 为空，R147 无法从 live API replay。
- [ ] 模型配置恢复后重跑 model-provider probe、tooling、DVWA preflight 与 active-workload 检查。

### R148 回退根因复核

- [x] 显式 `auth_mode=anonymous|none` 不再被 Host 或通用 worker 的浏览器会话自动附加覆盖；
  匿名 proof 不会被静默改写成 credentialed evidence。
- [x] 若显式匿名请求同时携带 cookie，typed provenance 仍标记为 credentialed，保持 fail-closed。
- [x] coverage debt 的 hard-cap projection 保留 `evidence_refs`、method、parameter、basis 和
  effect identity；压缩只缩短展示文本，不删除结算所需身份。
- [x] fail-first 定向测试、Host/context/worker 聚合 `605 passed`、guard `170 passed`、全量 unit
  `4523 passed, 4 skipped`，Ruff/compileall/diff check 通过。
- [ ] 尚未证明 six evidence-backed claims 能在 tools freeze 前全部获得 Judge terminal state。
- [ ] 尚未证明两个 upload mutation debt 能在终态前完成 same-path rollback/readback。
- [ ] 31 contract failures、24 workflow corrections、18 repeated artifact reads、9 duplicate
  successful actions 和 2 settlement windows 仍未经过新 live run 验证收敛。

当前仍为 **NO-GO for another live run**。回退原因已写入口径化分析：
`docs/history/runs/r148-regression-analysis.md`。

- [x] exact package `183abc039` 已推送 GitHub 并部署 Kali r156；archive SHA256
  `0b01adb1a2d90d25b51708b4bbfcd486241f1a74cc0dd892a277a8d827306343`，strict-clean 通过，
  同包 Host/context/worker 回归 `605 passed`。
- [x] r156 `/health`：commit/dirty/package 身份一致，worker running，active run/lane/ready/lease 全 0；
  `host_pentest` 为固定 `deepseek_official / deepseek-flash`、1M / 900K，live provider probe=`ok`。
- [x] 新 data root 当前 engagement 数为 0；未启动新 live run。
- [x] R148 已固化为失败基线；对 R124 和 R145 的 oracle 比较均失败，明确包含
  setup exposure、CSRF、brute-force 和 upload-directory regression。
- [ ] 在重新起 run 前，任何候选结果若低于 R124/R145 历史 capability high-watermark，
  必须停止后续 live 调试，先把真实 capability 恢复到基线；不能以 unit/guard 全绿替代。
- [x] 添加可执行高水位门 `scripts/capability_release_gate.py`；`run_acceptance.ps1
  -CandidateOracle` 对低于 R124/R145 的候选直接失败。
- [x] settlement 的 `safe_to_finish` 直接绑定 claim-ready obligations/opportunities；
  ready work 非空时不能 partial finish。
- [x] deferred claim 暴露 `claim_contract_gap` 与 `repair_plan`（证据种类、shape、
  candidate tools），不再依赖模型记忆缺失原因。
- [x] settlement 末仍有未结工作时终态为 `budget_exhausted`；
  不再用 `terminal_guard_finished_partial=true` 伪装成功。
- [x] ready proof 优先于 coverage fairness；breadth debt 保留，但不会注入竞争 checkpoint。
- [x] exact package `f7847290c` 部署 Kali r157；strict-clean 通过，相关
  Host/context/worker/high-watermark suite `614 passed`；服务 clean、idle、
  固定 `deepseek-flash` 1M/900K，live probe=`ok`，engagement 数 0。
- [ ] 远端 8 个旧 framework 环境测试在 r156/r157 同样失败，需单独修远端测试环境；
  该问题不阻塞本次 Host proof-liveness 相关影响面，但继续保留为部署工程债。
- [ ] 对照 `docs/history/runs/r124-r145-r148-capability-audit.md`，setup/CSRF/brute-force/目录/
  phpinfo/CSP/source-viewer 的 live capability recovery 尚未认证。
- [x] R157 机制复核：security=low 锁定；setup/phpinfo/目录/tokenless CSRF/brute-force 和
  real-Chromium CSP 均通过；source-viewer 确认不是当前计分 extended 项。
- [x] provider batch 分流的 claim 已持久化为 deferred draft，并在后续 workboard 中保留。
- [x] core dependency pins 已加入，远端 framework 在 pinned venv 下 `144 passed`。
- [x] 最新全量 unit `4534 passed, 4 skipped`、guard `170 passed`。
- [x] exact package `40849ae5b` 部署 Kali r158；strict-clean、同包 Host/framework/
  high-watermark suite `799 passed`，服务 clean/idle，模型与 context profile 正确。

### R159 clean acceptance 结果与新的起 run 门

- [x] 只启动一次 R159 clean acceptance run；未补跑，结果未改写。
- [x] R159 的 scorecard、oracle、capability gate、contract replay 和两份 trace 已冻结。
- [x] R159 invariant replay 通过，`violations=[]`；behavior-strict 仍因 7 个 duplicate
  successful actions 失败。
- [x] R159 终态诚实记录为 `budget_exhausted / unresolved_work_at_settlement_end`，
  未伪装成 `finished`。
- [ ] R159 capability gate 对 R124 和 R145 均失败：缺 stored XSS、CSRF、brute-force 和
  uploads-directory；16 findings 低于 R124 的 20，extended recall 4/8 低于历史高水位。
- [ ] stored-XSS 的 marker/assertion 与 durable write 必须统一，且重复 browser action 必须
  在第二次出现时切换策略或明确终结。
- [ ] CSRF 必须完成 tokenless state change、readback、rollback 和 restoration readback。
- [ ] brute-force 必须形成 durable `credential_accepted` oracle，并绑定 brute endpoint。
- [ ] uploads-directory Judge evidence 必须显式携带 anonymous/cookie-free provenance。
- [ ] upload mutation cleanup 与 coverage debt 必须在冻结前收口。
- [ ] 23 contract failures、2 次 decision-loop breaker、7 个 duplicate successful actions
  必须由 fail-first replay/合同测试证明收敛。
- [ ] prompt median 94,509、110 turns、126 Host calls 和 187 tool calls 仍需按能力不退化门优化。
- [x] R159 后旧上传残留已删除；`/hackable/uploads/` 认证 autoindex 已验证为空。
- [x] `check_dvwa_preflight.ps1` 已加入 uploads 空目录硬门。
- [x] r158 服务已重启清除陈旧 daemon 投影：active run/lane/ready/claimed/lease 全 0。
- [ ] Results Writer narrative 不得依赖 deterministic fallback 才完成。

当前仍为 **NO-GO for another live run**；上述未完成项全部通过 replay、contract、
high-watermark 和能力不退化门后，才可申请下一次唯一 clean acceptance run。

### R159 后离线修复门

- [x] artifact per-URI read cap=2；R159 的重复读取投影最多降到 10 次。
- [x] browser action identity 在 script JSON string/object 两种 provider 序列化下稳定；
  重复已成功 browser action 会在执行前阻断。
- [x] stored-XSS frontier 使用 `http_state_change_workflow`，并要求 effect_probe browser
  + rollback/readback；workflow 产生带 method/target 的 `state_change_readback`。
- [x] CSRF 和 upload frontier 暴露完整 state transaction 模板。
- [x] `http_intruder.payloads` provider schema 为 array；`known_valid_payload` 必须同时出现在
  payloads 中，只有正控制匹配才产生 `credential_accepted`。
- [x] sensitive surface opportunity 按具体请求保留 anonymous/credentialed provenance。
- [x] mandatory state-change/client-execution proof checkpoint 优先于 generic breadth；
  通用 debt 仍保留，不被删除。
- [x] 全量 unit `4542 passed, 4 skipped`；新增 R159 冻结 trace 反事实测试通过；
  guard `170 passed`；Ruff/diff check 通过。
- [ ] 仍未进行新的 live run；上述修复只完成离线/合同验证，不能替代 R124/R145 capability
  high-watermark 的真实认证。
- [x] 提交 `9325fd6be52c` 的 exact package `9325fd6be.zip` SHA256
  `ba63128b1a68ac26976a926a49a09bba51e2c209d1a4dee51faf21769421ebe2` 已部署 Kali r160；
  strict verify 通过，同包相关 suite `615 passed`。
- [x] r160 `/health` clean、worker running、active run/lane/ready/claimed/lease 全 0；
  fixed `deepseek_official / deepseek-flash`、1M/900K，live provider probe=`ok`，
  tooling required/recommended missing 均为 0。
- [ ] 下一次唯一 clean acceptance run 仍需用 R124/R145 高水位门验证真实能力恢复。

### R160 acceptance 结果（失败，禁止补跑）

- [x] 唯一一次 R160 clean acceptance run 已执行，engagement `eng_r160_dvwa_20261122`。
- [x] 结果、oracle、capability gate、scorecard、replay 和两份 trace 已冻结。
- [x] uploads autoindex 运行后为空；`zt99.txt` 返回 404。
- [ ] Host 终态为 `budget_exhausted / unresolved_work_at_settlement_end`，不是成功终态。
- [ ] 12 findings、core 4/6、extended 2/8，低于 R124/R145 历史高水位。
- [ ] SQLi、upload、stored XSS、CSRF、brute-force、CSP、user directory 和 phpinfo 未形成
  全部 accepted findings。
- [ ] 17 contract failures、12 invalid arguments、4 duplicate successful actions；
  behavior replay 仍失败。
- [ ] 下一次起跑前必须先修复 upload change-stage、CSRF baseline、SQLi conservative
  promotion、scored brute endpoint 和 duplicate-action identity。

当前继续保持 **NO-GO for another live run**；不得以补跑掩盖 R160 失败。

### R160 后能力保持门

- [x] evidence opportunity 满足 proof plan 时只在工作板生成可编辑候选草稿；claim
  必须由模型显式提交，平台不代替模型决定 claim 范围。
- [x] credential baseline/readback 归一为只读 transport；upload readback 可补强 change。
- [x] SQLi draft 不扩大未证明的 users 表/数据库修改影响。
- [x] brute-force candidate 绑定实际 tested endpoint，正控制才产生 credential_accepted。
- [x] duplicate read 只接受相关同路径 mutation 授权，无关 mutation 不能重放旧读取。
- [x] 新增 `scripts/capability_maturity_gate.py`，把 capability high-watermark、replay、
  behavior-strict 和 scorecard 统一成 fail-closed 门。
- [x] 新增能力转换矩阵测试，覆盖 9 个 effect shape。
- [x] 全量 unit `4558 passed, 4 skipped`；guard `170 passed`；发布门脚本 `264 passed`。
- [x] exact package `5ac41c440` 已部署 Kali r161；strict verify 通过，同包相关 suite
  `629 passed`；服务 idle、固定 deepseek-flash 1M/900K，live probe=`ok`。
- [ ] 跨目标场景验证仍需完成；当前仍为 NO-GO。

### R161 acceptance 结果（失败，禁止补跑）

- [x] 唯一一次 R161 clean acceptance run 已执行，engagement `eng_r161_dvwa_20261123`；
  Host `failed`，scorecard `0.61 / FAIL`。
- [x] scorecard、oracle、contract replay、Host trace、behavior trace 已冻结。
- [x] canonical ledger 有 18 findings / 9 classes，evidence binding 100%，replay state
  invariants PASS。
- [x] finish preflight 的 unknown terminal evidence 已通过 fail-first 回归修复；未知/截断 ref
  被移除并记录，不再阻断终态。
- [x] report projection 现跨最新 workboard 事件保留最后完整 projection；terminal callback
  冻结完整 canonical snapshot。R161 trace 离线反事实投影为 18 confirmed、0 duplicate、
  core 5/6、extended 6/8。
- [x] terminal closure 会释放已 `failed` task 上的 active lease，同时保留 `failed` 状态；
  `active task=0 / active lease=1` 的终态组合已由回归阻断。
- [x] stored-XSS browser execution、credential baseline/readback 和 multipart absence
  baseline 已形成通用 workflow 闭环；真实 target response 仍须新 run 验证。
- [x] 同源 discovered GET 只进入模型可见的未访问 endpoint frontier；平台不追加
  automatic observation sweep，也不代替模型选择下一次目标动作。HTML script source 和
  JSONP callback 仍可作为 surface/opportunity 事实登记。
- [x] intruder all-matches 不再返回 success；provider control/action 混批、surface/class/
  applicability 方言和可唯一恢复的截断 evidence ref 已做确定性归一。
- [ ] R161 本身仍缺 setup exposure、CSP browser execution 和 user-directory evidence；
  current mechanics only expose these surfaces to the model and cannot rewrite R161.
- [ ] R161 原始 22 calls / 6 success / 15 failed workflow、21 contract failures 和 8 个
  duplicate successful action 仍是历史 trace 读数；其共同机制已有回归，但需下一次 trace 认证。
- [ ] endpoint coverage 66.1%、39 debt、11 discovered endpoints 未访问；prompt median
  74,399、cache 88.13%（scorecard 88.43%）仍高于/低于成熟门。
- [x] R161 frozen trace 已证明 11 个 endpoint debt 可产生 safe-GET 候选，截断 evidence ref
  可唯一恢复为完整 ledger id。
- [x] post-R161 cross-domain targeted suite `668 passed`；全量 unit `4576 passed, 4 skipped`、
  guard `170 passed`、acceptance `265 passed`，Ruff/compile/frontend gates 通过。
- [ ] post-R161 exact package、远端 Kali 同包回归和新的 live run 尚未执行。

当前继续保持 **NO-GO for another live run**。完整归因见
`docs/history/runs/r161-after-action.md`。

### R185 后能力投影门

- [x] accepted verdict 不再因非阻断 limitation 被 projection 层降级；无 evidence 仍 fail closed。
- [x] R124/R145 accepted verdict 反事实投影保持 `20/20` 与 `16/16`。
- [x] weak-session origin 与精确目录身份不再被报告中的其它 URL 合并。
- [x] CSRF Host/tool 两条路径统一要求 cross-site ambient-session proof。
- [x] weak-ID 可预测序列和 CSP policy observation 已进入 typed evidence/proof plan。
- [x] stored-XSS cleanup preflight 与完整 proof path 已纳入 holdout gate。
- [ ] 当前修改的 exact clean commit 全量 unit、guard、deterministic replay、holdout、
  regression 与 pre-run release gate 尚未完成。
- [ ] 真实 CSRF、CSP、weak-ID、stored-XSS 路径仍需最终授权 live run 认证。

当前继续保持 **NO-GO for another live run**。详见
`docs/history/runs/r186-pre-run-capability-closure.md`。

### R186 唯一 live acceptance 结果

- [x] Host `succeeded / finished`，Report Writer 完成，active tasks/leases 为 0。
- [x] replay state/behavior invariants PASS，report/ledger consistency=true。
- [x] setup finding 的 control-URL 投影错误已由 fail-first test 修复。
- [ ] R186 live 只有 16 findings、core 5/6、extended 5/8、cache 89.93%，低于能力门。
- [ ] CSRF、CSP、users listing 和 total finding floor 仍未通过。
- [ ] scorecard 与 post-run release gate 均为 FAIL；当前分支不得 stage-lock。

当前继续保持 **NO-GO for another live full run**。详见 `docs/history/runs/r186-after-action.md`。

R186 后新增离线门：

- [x] CSRF baseline/changed/restored state 必须使用同一个独立 oracle。
- [x] CSP policy observation 必须携带同页 POST browser action。
- [x] directory index parent link 必须派生父目录 probe surface。
- [x] deterministic replay floor 提升到 42。
- [x] 316.8K transcript watermark 未被提前 projection 改动。
- [x] tool transcript 写入改为 typed-fact/evidence-pointer 摘要；R186 可重放工具历史约减少 57.1%。
- [ ] context median、CSRF live transaction、CSP live execution 和 users live finding 仍需后续验证。

当前仍是 **NO-GO for another live full run**。

### R187 后离线修复复核

- [x] 同一 obligation 第 2 次 claim contract failure 后，exact evidence-derived safe draft
  会在 preflight 前确定性补齐，Judge 仍是唯一 acceptance authority。
- [x] settlement finish 遇到 claim-ready evidence 时先提交最多两批 safe drafts，再允许
  truthful partial close。
- [x] R187 冻结状态可投影 6 个 exact safe drafts，包括 reflected XSS、users/uploads 目录与
  `/hackable`/`/docs` 暴露。
- [x] `brute_force_authentication` / `credential_brute_force` canonical 到 `brute_force`；
  R187 反事实 oracle 的 extended recall 恢复为 `3/8`。
- [x] scorecard/replay prompt median 统一使用 `statistics.median`；R187 两侧均为 `95,882`。
- [x] CSRF workflow 支持 `cross_site_origin`，异源、session Cookie、无 anti-CSRF token 和
  禁止自动 token 注入四项同时满足后才可产生 `cross_site_verified`。
- [x] 3xx/401/403 endpoint 保持为 post-auth retry candidate，登录后进入 typed workboard，
  只有认证后的真实内容响应才清除。
- [x] 网络工具 transcript 按 batch 共享摘要预算并保留 head/tail marker；历史参数、重复
  ready-claim checkpoint、旧 Judge/reflection 文本均保持 append-only 但降低单条体积，
  Host transcript watermark 未降低。
- [x] full unit `4699 passed, 4 skipped`、guard `170 passed`、deterministic replay `48/48`、
  R124/R145 counterfactual `20/20`、`16/16`。
- [ ] 6 个 safe drafts 尚需 Judge 与新的 live trace 认证。
- [ ] CSP browser execution、authenticated phpinfo 和 context/cache/turn ratchet 仍未收口。

当前仍是 **NO-GO for another live full run**。详见 `docs/history/runs/r187-postfix-closure.md`。

### Objective-first Host 收口（2026-12-08）

- [x] benchmark/objective mode 在目标工具执行前要求模型登记一份 typed
  `objective_contract`；合同字段创建后不可偷换。
- [x] 合同可由 Judge verdict 的目标、模型声明的等价 target alias 或 evidence identity
  满足，不要求平台替模型推断唯一 URL。
- [x] 当 operator 声明 proof channel 时，合同必须选择其中一个精确 channel，其他 path/port
  继续 fail closed。
- [x] proof delivery 只有真实 observed HTTP 2xx 且模型对 exact delivery id 复核为 match
  才进入 objective completion；payload 只保留 hash/length，不持久化正文。
- [x] objective 完成后，普通 coverage/claim-ready 工作转为显式 residual risk；mutation
  cleanup、finding contract、inventory overflow 和 target unreachable 仍为 blocking。
- [x] `settlement_ready_for_finish` 只信任统一 safety reading，不再把 coverage-only
  `complete` 当成绕过 mutation cleanup 的第二终止权威。
- [x] 普通 Host prompt/context tail 不注入 objective 字段，保持既有缓存前缀。
- [x] 新增 3 个 deterministic replay 场景，场景 floor 从 67 提升到 70。
- [x] exact clean commit `c994a15d4` 的 full unit `4772 passed`、guard `171 passed`、
  replay `70/70`、holdout `99 passed`、frontend build、pre-run release gate 和 Kali
  同包 `762 passed` 均通过；控制面绑定 package SHA 且保持 idle。
- [ ] live capability outcome 尚未验证；只有 operator 发出最终 run 请求后才授权。

详见 `docs/objective-first-runtime-closure-2026-12-08.md`。
