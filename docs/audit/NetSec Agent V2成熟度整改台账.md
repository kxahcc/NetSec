# NetSec Agent V2 成熟度整改台账

更新时间：2026-12-19
维护分支：`feat/runtime-v3-capability-expansion`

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

## R102 干净验收基线

- 完整 run：`eng_r102_dvwa_20261115`
- 终态：`budget_exhausted / target_unreachable`
- canonical findings：11
- 漏洞类别：命令注入、SQLi、布尔盲 SQLi、LFI/路径穿越、文件上传 RCE、CSRF、弱会话、reflected/stored/DOM/view-source XSS
- Host 回合：106（96 proof + 10 settlement）
- Host 模型调用：114
- Host 工具调用：174 / 256，其中 resource reads 52
- Host run token：10,487,719（Host prompt 9,809,082）
- Host run cache hit：88.09%（Host 88.74%）
- Host run 成本：$0.410820
- 两次显式报告刷新后的项目报告读数：10,778,417 token、88.16% cache、$0.522621；增量来自验证报告 writer，不属于漏洞证明阶段
- 契约修复尝试：18；空 claim 7 次
- artifact repeat：16；prompt chars 中位数 301,613，最大 470,300
- CoverageDebt：35；未访问 endpoint 1；未审查 input 3；surface review debt 9；未解决 mechanism requirement 1
- 报告：模型生成中文草稿，11 findings，report/ledger/API consistency=true；`completion_ready=false`

目标 `127.0.0.1:9100` 在 21:47 左右先出现 connection reset，随后连续 connection refused，终态时 `curl` 和监听端口均确认不可达。Runtime 在连续 transport failure 后停止 target tools，并把尚未完成的 surface/input 显式保留为 debt；没有将目标不可达伪装成覆盖完成。该终态属于靶场运行环境中断，不是 Agent 主动终止。

R102 相对 R101 的关键改善是能力主路径恢复：11 条 finding 均来自 target-bound typed evidence，上传的写入、执行、回读和清理证据完整，反射/存储/DOM XSS 均消费了浏览器执行断言，blind SQLi 使用 true/false 响应差异，CSRF 使用 tokenless state change + readback + restore。报告正文没有使用平台拼接或伪造 finding。

## R103 clean run 基线

- 完整 run：`eng_r103_dvwa_20261115`
- Host run：`host_asset_url_798054e338c75cb22395_handoff_48238371a1fb5d3d`
- 终态：`budget_exhausted / settlement_coverage_incomplete`
- canonical findings：7
- 类别：default auth、command injection、SQLi、LFI/path traversal、CSP XSS、CSRF、file upload RCE
- Host 回合：120（proof handoff 114 + 6 settlement）；proof tail 3 段
- Host 模型调用：131；工具：226 / 256
- Host prompt：11,009,463 token；cached 9,659,392；uncached 1,350,071；cache 87.74%
- 模型组件拆分：Host Agent 120 次调用、10,359,334 prompt、9,391,232 cached、cache 90.65%；Evidence Judge 30 次调用、650,129 prompt、268,160 cached、cache 41.25%
- Host 成本：$0.527340；报告完成后总 token 11,722,933、总成本 $0.567369
- 契约 repair：13
- coverage debt：34；blocking 18、deferred 15
- blocking：evidence_triage 9、mechanism 7、mutation 1、proof 1；deferred：16 static surface review 中的大部分按 policy 延迟
- artifact repeat：22；resource reads：78；`resource_read + curl_http_probe` 仍占主要工具量
- 报告：中文模型草稿，7 findings，ledger/export consistency=true，`is_partial=true`

R103 的改善：

- contract failures 从 R102 的 18 降到 13，且没有出现空 claim 连续重复。
- `tool_search`、`tool_detail`、skill、experience、run history 均实际使用；不再只有 generic HTTP。
- CSP XSS 通过浏览器执行证据得到确认，说明机制发现不依赖固定 DVWA 模块列表。
- static surface debt 已正确进入 deferrable，不再单独阻止完成。
- 报告 writer 的 project-only 模式完成，`mission_report_ids=[]`，未再重复生成 mission reports。

R103 仍暴露的问题：

1. proof tail 连续延长了三段，从 96 推到 114；末段新增 hypothesis 多、有效 evidence 少，settlement 只剩 6 回合，最终 blocking 18 未清。
2. evidence triage debt 按重复证据重复计数：`xss_s` 同时产生 3 条相同 target 的 triage debt；mechanism debt 也存在同 target/class 重复。
3. 命令注入 finding 的 canonical `method=GET, parameter=''` 与 PoC 的 authenticated POST `ip` 不一致；Judge 接受了方法/参数不一致的 claim。CSRF/CSP finding 的 parameter 也丢失。
4. 标准 reflected/stored XSS、blind SQLi、weak session 未覆盖；只找到 CSP XSS。surface semantics 已提出 xss_r/xss_s/sqli_blind，但没有在预算内完成验证。
5. `/vulnerabilities/javascript` 在 settlement 仍被创建新的 POST surface review，触发 `settlement_surface_review_requires_prior_observation`；模型在 close 阶段仍尝试把未观察 POST 作为 reviewed。
6. `surface_review_disposition_invalid` 出现 3 次，`applicability_record_invalid_name/key` 3 次，说明 control schema 仍有模型可轻易产生的结构错误。
7. 报告执行摘要把 canonical command-injection 的 GET 事实原样写出，但同时保留 POST PoC；格式一致而语义不一致。
8. cache 87.8%，未达到 90%；resource read 仍接近工具调用 35% 上限，artifact repeat 22。

## R103 合同收口

本轮不以“把 debt 数字降下来”为目标，而是修正 debt、claim 和执行资格的共同语义：

| 问题 | 修正 | 合同验收 |
| --- | --- | --- |
| 同源证据重复 triage，不同输入/方法却被误合并 | triage 身份使用 target、method、parameter、fact shape 和 suggested class；`weak_session` 等资源级机制忽略请求参数噪声但保留全部 evidence/opportunity ids；mechanism 必须保留 method 边界 | 相同输入重复观测合并；`txtName`/`mtxMessage` 保持两条工作；GET query 与 POST form 保持两条工作 |
| proof tail 只看“有新响应”便继续 | 首段可由边界附近的新证据开启；后续段必须有 canonical finding 增加或 blocking debt 真正下降 | 新 HTTP/typed evidence 单独出现不再续段；accepted finding 或 blocking 下降可续一段 |
| opportunity 证据无法转成 finding | 已有 target-bound evidence opportunity 现在可以成为 claim 起点：`obligation_id=opportunity:<id>`，运行时会先物化 typed obligation，再由独立 Judge 判定；证据不匹配直接拒绝 | 无 ready obligation 但有浏览器执行机会时允许 submit；无绑定证据时拒绝；unknown differential 也保留 claim 起点 |
| command-injection subject 与 PoC 脱节 | 仅在观测输入无歧义时归一化 method/parameter；显式冲突方法不被猜测覆盖；多参数不自动拼成伪参数；claim、hypothesis、obligation 同步 | R103 的 `GET/''` 可归一为 `POST/ip`；显式 DELETE 不被无关 GET hint 改写；多字段保持空 parameter 等待明确证据 |
| settlement 把未执行 POST 当成凭空 surface | parsed form 的 target-bound method 属于已观测 surface；无 source/evidence/tool 的 inventory 行仍 fail closed | form POST 可 disposition；unbound POST 继续触发 `settlement_surface_review_requires_prior_observation` |
| 上下文只取最早 opportunity，信息型记录挤掉高价值证据 | open opportunities 按 evidence directness、unknown differential、新近度排序，而不是只按写入顺序 | 目录列表/setup 不再挤掉浏览器执行和未知 differential |
| native control schema 允许空 disposition/身份 | applicability 只强制 endpoint/name/basis/reason，method/location 由唯一观测补齐；surface review 强制非空 endpoint/method/disposition/basis/reason，拒绝额外字段 | 空 disposition、空 basis、空 endpoint、拼写漂移在 provider schema 层即被限制 |
| 未决 obligation 终止后 hypothesis 留活 | settlement terminalization 同步 source hypothesis 为 `not_attempted` 并记录 matched obligation | 不再出现 obligation 已终止而 hypothesis 仍 testing |

R103 使用新 reducer 离线回放：debt 34 → 33，blocking 18 → 17，evidence triage 9 → 8。减少项来自真实同源 cookie 观测合并；GET/POST、不同参数和真实 proof/mechanism 缺口全部保留。当前不会把该结果解释为“覆盖已经修好”。缓存指标现已按组件拆分：R103 Host Agent 实际为 90.65%，达到 Host 目标；41.25% 的 Evidence Judge 是独立判定上下文，不能与 Agent 主循环混为同一个退化信号。7 条 finding 的覆盖基线仍需新 run 验证，但不再以完整 run 代替合同回归。

## R103 opportunity→claim bounded replay

为避免再次用完整 run 当调试器，本轮只使用 R103 已保存状态、真实 settlement prompt、同一 DeepSeek 模型和 Evidence Judge，不执行目标工具：

| 阶段 | 结果 |
| --- | --- |
| 初始 replay | 模型提出 3 条 claim，但 weak_session 和 info_disclosure 被 proof-lane 合同静默 deferred，仅 reflected XSS 进入 Judge |
| proof-lane 修正后 | weak_session 的 cookie 属性证据、directory listing 的 readback 证据均可进入 Judge；resource-level opportunity 不再占用多个上下文槽位 |
| 聚焦 stored/blind replay | 模型从 browser execution 与 control/payload differential 自主生成 stored XSS、blind SQLi claim，两条均 Judge accepted |
| 全工作集 replay | 模型一次提交 reflected XSS、stored XSS、CSRF、blind SQLi、weak_session、directory listing 6 条 claim；6 条全部通过 runtime validation |
| Judge 结果 | reflected XSS、blind SQLi、窄化后的 cookie finding、directory listing accepted；stored-XSS 字段过度绑定和 POST CSRF 被正确 refuted |
| 确定性 finish replay | 应用上述 verdict 后 blocking debt 17 → 9、总 debt 22，但仍为 `safe_to_finish=false` |

本轮由 replay 直接修正的通用合同：

- opportunity 的 canonical 短 ID、唯一 alias、target/evidence 绑定和 claim materialization。
- proof lane 只认可 claim 实际引用的 evidence，不再用同一 target 上未被 Judge 收到的 fact 补足。
- 先 deferred/后通过的 sibling claim 不再污染 surface dedupe 基准。
- `weak_session` 接受 `insecure_session_cookie` / `session_cookie_reading`；`info_disclosure` 接受 directory listing、setup exposure 和内容 readback。
- opportunity 上下文带 bounded target-binding URLs 和脱敏结果摘要，使 bound differential 与 browser execution 在 settlement 时可自包含判断。
- XSS 必须绑定实际观测字段；tokenless state change 不再自动等于 CSRF，只有验证了 SameSite/method 允许的跨站 ambient-session 请求才算 `csrf_state_change`。
- Evidence Judge 输出上限从 8192 提升到 16384；CSRF reasoning 曾耗尽 8192 并在 correction 后仍无最终 JSON。

仍有 9 条 blocking debt，主要是 javascript 的 GET/POST 机制、javascript 认证绕过 proof、setup triage、captcha CSRF、brute/auth、brute mutation 恢复和 xss_s sibling mechanism。它们不是本轮 claim 链失败，而是 R103 确实没有在预算内完成。当前可以用一次新 run 验证模型能否在新合同下于 proof 阶段提前处理这些工作，但不能把 bounded replay 或新的 claim 数量当作最终覆盖成功。

## R104 clean run 验收

- Engagement：`eng_r104_dvwa_20261115`
- Host run：`host_asset_url_798054e338c75cb22395_handoff_0024caf1b37bbcd4`
- 运行前环境：open_mode、无人工 gate、控制面/daemon idle、DVWA 200
- Proof：96 回合上限 + 2 个有效 proof-tail 段，到第 108 回合进入 settlement
- Host：122 次模型调用、155 次工具调用
- Token：10,647,308 prompt；9,437,696 cached；1,209,612 uncached；completion 352,341；cache 88.64%
- 成本：Host `$0.421157`；Stage 1 + Host engagement 合计约 8.44M event-token 读数，报告阶段另计
- Canonical findings：12
- Verdict：12 accepted、1 refuted、1 testing；canonical debt 27，blocking 7、deferred 20
- 主要 findings：默认认证、SQLi、blind SQLi、setup 信息泄露、LFI、CSRF、phpinfo/uploads 信息暴露、stored/reflected/DOM XSS、上传、命令注入
- 旧终态：`contract_repair_exhausted / settlement_contract_repair_exhausted`
- 合同 repair：32

R104 的改善是能力结果不再退化：12 条 confirmed 覆盖了 R103 缺失的 reflected/stored XSS、blind SQLi 和多个认证后攻击面；proof tail 只续了 2 段，没有 R103 的三段无效延长。剩余 blocking debt 已经是 7 个 evidence triage，不再是 proof/mechanism/mutation 大面积未终态。

R104 仍不合格的地方：

1. claim-ready opportunity 对外公布的数量大于实际带详情进入上下文的数量，模型因此多次选择 `submit_claims` 却提交空数组。
2. settlement 连续产生空 disposition、无 evidence 的 tested surface、甚至 `execute_tools`，共造成 32 次 repair。
3. 有 12 条 accepted 时，settlement contract repair 耗尽仍被标成 `contract_repair_exhausted`，语义上应结束为 truthfully partial session。
4. generated report 需要等运行记录结论修正后重新评估；旧 run 不追改历史记录。

本轮随后已修正：

- claim-ready IDs 与 context 中实际可见的 opportunity 集合统一为同一批 8 条，禁止模型看到“无详情 ID”。
- opportunity 追加 target-binding URL 与脱敏 bounded evidence preview。
- settlement contract repair 耗尽时 terminalize 未决 obligation 并走正式 `finish`，保留 blocking/deferred debt 和 partial disposition；不再转成 runtime contract failure。
- terminal guard 仅在显式 `settlement_contract_repair_partial_finish` 标记存在时允许 `finished + partial`，target unreachable 等路径仍保持 truthful budget/outcome。

### R104 合同收口（离线回放与单测）

- settlement 冻结后只允许 `submit_claims`、`finish`；`execute_tools`、`request_gate`、`record_state` 均由 canonical validator 拒绝。把 coverage 数组伪装成 `execute_tools` 的路径也被拦截。
- settlement 的 provider 原生工具只下发 `submit_claims`、`finish`；tool-free repair 不再覆盖 work mode 或恢复 `record_state`。
- proof 与 settlement 的连续合同失败计数分域。进入 settlement 时清空 proof 的 consecutive streak，但保留 lifetime telemetry；R104 的第一次截断不再继承前三连败而立即终止。
- settlement claim 批次上限为 2。R104 把 6 条 opportunity 与 target_review 放进一次输出，在 12,288 completion token 处截断；现在由 Judge 在批次之间推进，而不是生成一个巨型 JSON。
- 空 `submit_claims` 若已有 evidence-ready obligation/opportunity，会进入只暴露一个 `submit_claims` schema 的单回合 repair，并携带精确 ID；不再重新暴露宽泛目标工具。
- evidence opportunity 以 target/method/parameter/class 形成唯一语义 triage 单元，tool-result ID 只作 provenance。同一表面的重复工具结果合并 evidence refs，canonical debt 也读取同一集合。
- Stage 1 `candidate_surfaces` 统一接受 `target`/`endpoint`/`url` 与 `parameter`/`param`/`name`，并推断 GET query / POST body location；未处置 candidate 现在是可关闭的 surface-review debt，不再从 canonical coverage 中消失。
- target unreachable 的 `finish` 仍以 `budget_exhausted/target_unreachable` 结束，不能被 settlement 的 truthful partial finish 吞成成功。

上述修改只改变后续运行能力与历史状态回放，不追改 R104 的历史 run 记录。R104 回放仍显示 12 accepted 与 7 条 evidence-triage blocking debt；这 7 条是真实待归因机会，不是重复计数。

本地全量单元回归：`4190 passed, 4 skipped`。Kali 同一 `.venv` 的 Host/领域账本/调度/报告聚合回归：`661 passed`。控制面已显式重启，API `ok`、worker `running`、active Host/run/lane 均为 0、`has_ready=false`；本轮未启动新完整 run。

## R105–R107 端到端验收

R105 在 clean run 第 42 回合暴露新的 context contract：claim-ready opportunity ID 仍可见，但 exact `evidence_refs` 详情在 16K workboard 压缩时被丢弃，模型只能猜绑定；同时同一输入的 classified/unclassified opportunity 被当成两个 triage 单元。修复后：

- `claim_ready_opportunities` 成为压缩时不可丢的最小合同，包含 exact `obligation_id`、target、method、parameter、class hints 和 evidence refs。
- 同一 target/method/parameter 的 evidence opportunity 统一为一个 triage 单元，class 提示合并但不丢证据。
- 空 claim、evidence 绑定错误和未知 claim id 进入单回合、只暴露精确 `submit_claims` schema 的修复。

R106 在 resume 诊断中验证了单 claim 失败隔离：active claim repair 遇到后续空 claim 时，不再把整个 Host session 判成 contract failure，而是只把该 claim 放入 cooldown，其他目标工作继续，最终从 3 条 accepted 增长到 12 条。

R107 是新的 clean run，也是第一条真正走到正常终态的完整验收：

- Engagement：`eng_r107_dvwa_20261116`
- Host run：`host_asset_url_798054e338c75cb22395_handoff_0bbcfc3a7bd5ae14`
- 终态：Host run `succeeded`；target loop `finished`；报告 `is_partial=true`
- 回合/模型调用：117 turns / 134 Host calls；另有 Judge 调用独立统计
- Host usage：10,257,454 prompt，8,809,088 cached，1,448,366 uncached，314,982 completion；cache 85.88%；Host cost `$0.432674`
- Canonical findings：12 unique confirmed，无重复 finding、无 surface 误分类，evidence-bound ratio 100%
- Verdict：12 accepted、2 refuted；最终 1 testing、1 not_attempted，全部 open obligation 已 terminalize
- Coverage debt：31；blocking 14、deferred 17
- 外置 DVWA oracle：core recall 83.3%，extended recall 16.7%
- Agent scorecard：`FAIL`，score 0.6979

R107 已覆盖 SQLi、blind SQLi、命令注入、LFI、上传、reflected/stored/DOM/CSP XSS、默认认证、Brute Force 认证边界、weak session 和 upload directory listing。仍缺 setup exposure 的窄化 claim、CSRF 终态、source-viewer traversal 以及部分浏览器/JSONP 机制终态。

这轮同时修复了三个派生层不一致：

- succeeded Host run 不再必然掩盖 settlement blocking debt；truthful partial finish 使用 `partial_after_model_finish`，报告和 lifecycle event 都保留 partial 语义。
- 报告 partial 判定现在读取 canonical settlement debt，不再出现 `is_partial=false` 但 blocking debt=14 的矛盾。
- Host success + truthful partial 现在是验收脚本允许的显式状态；静默把 partial 当 success 仍然失败。

尚未达标的主要维度：

- E：知识库检索 9 次，但没有形成 claim citation；tool-search 发现的能力没有被实际使用。
- H：4 个输入未审查、1 个同源端点未访问、9 个机制未终态；unique findings 12，低于 DVWA profile 21；confirmed classes 7，低于目标 8。
- J：cache 85.9% 低于 90%；prompt median 69.5K 高于 48K；117 turns / 134 calls 远高于 40 / 45 目标；重复工具比例 10.7%。

因此当前结论是：**runtime 主通路已经真正可正常结束，报告/生命周期真值也已收口；但自主覆盖面、上下文效率和工具/知识利用率仍未达到成熟系统标准。不会在这些指标未改善前继续用完整 run 作为主要调试手段。**

## R107 后三项集中收口（未起新 run）

R107 之后只保留三个顶层问题，每项都包含实现合同和验收指标，不能用单点补丁冒充完成：

| 项目 | 设计 | 当前实现 | 离线/单测验收 |
| --- | --- | --- | --- |
| 自主覆盖收敛 | 从真实 surface/input/response semantics 推导工作，不构造固定漏洞类别笛卡尔积 | 覆盖调度同时纳入 `input_review`、`endpoint_visit`、`mechanism`；每项 frontier debt 独立跨 checkpoint 计龄，新增债务不再重置旧债务的 starvation clock；第二次持续未处理即进入可修复硬合同 | R107 state 回放中 4 个未审查输入会在第二个 breadth checkpoint 成为 required candidates；相关边界测试通过 |
| 上下文、缓存与成本 | durable facts 为唯一真相，transcript 只是滚动缓存；动态 claim 不污染 Judge 稳定前缀 | provider `1M` 是能力上限，Host role 显式使用 `900K` 留出输出/安全余量；transcript 保留 320K 工作水位、压缩后回到 25%，避免为了降低 prompt 中位数而把 R107 的 2 次 compaction 放大到约 5 次；不可变 artifact/GET 读取回执跨压缩保留，动态 workboard 回执仍过期；settlement workboard 上限 28K；Judge 拆为稳定 system + target/evidence catalog + claim-specific tail | R107 最后一块 settlement context 从 44,610 字符回放到 26,242 字符；Judge 两个不同 claim 的 system/catalog 前缀字节一致；transcript 水位与 compaction runway 有专项回归 |
| 工具、Skills、知识库、MCP 使用 | 能力发现必须可执行、可归因，不把“看到”当成“使用” | `tool_search` 零结果区分“Agent 控制动作”和“能力不匹配”并给出下一步；planner knowledge 进入稳定 Host 面板并可被 `source_usage` 精确引用；source shortlist 优先保留已加载及当前机制相关 skill，而不是只截前三条；未使用来源仍要求明确理由 | R107 的 `tool_search("submit_claims")` 路径不再静默放弃；知识/技能归因和 source ranking 均有合同测试 |

本轮截至当前完成：

- Host/context/worker/agent-framework/surface/tool-search、prompt-cache、MCP、tool-surface 与 acceptance 定向聚合回归：`729 passed`。
- `ruff` 与 `git diff --check` 通过。
- R108 已完成一次真实 clean run；其真实结果与失败根因见下一节，不能把本轮合同测试等同于最终能力通过。

## R108 clean run 与 coverage repair 根因修复

运行前置：Kali 控制面重启并加载本轮代码、worker idle、active run/lane/lease 均为 0、DVWA reset 成功、上传目录 0 文件。Engagement：`eng_r108_dvwa_20261116`；Host run：`host_asset_url_798054e338c75cb22395_handoff_86fe6363086c6394`。

R108 在 Host turn 39 以 `contract_repair_exhausted / coverage_contract_repair_exhausted` 失败，而不是 network、model provider 或 lease 故障。失败前读数：

- 5 条 accepted（外置 oracle：5 unique confirmed，evidence-bound ratio 100%，surface 误分类 0）
- 39 Host turns、43 Host model calls、66 tool calls
- Host cache 83.01%；整体 cache 83.94%
- prompt token median 58,185；0 次 transcript compaction
- Cost 约 `$0.119652`（Host state；报告聚合约 `$0.131007`）
- core recall 66.7%（command injection、SQLi、LFI、upload 命中），extended recall 0%
- scorecard `FAIL / 0.6413`

直接根因：`coverage_lane_starvation_ignored` 在多个 checkpoint 重复出现并累计 12 次；同一 breadth gate 连续 miss 后，通用 contract-repair 上限把仍有 open proof obligations 的 Host session 直接判成失败。模型并没有停止工作，之前已经持续产生 SQLi、命令注入、LFI、上传和目录泄露等有效证据；把覆盖 bookkeeping 的未服从升级成整个 run 的致命错误，是错误的故障域边界。

已修：

- 当前强制 breadth 候选以 `required_coverage_actions` 直接进入当前工作板，包含 exact endpoint/method/parameter/kind/basis/evidence shape。
- 同一 breadth gate 允许一次纠正；第二次仍 miss 就进入 bounded cooldown，而不是继续消耗普通 contract-repair 名额。
- cooldown 只暂停“强制 breadth gate”，不删除 canonical coverage debt，也不暂停其他 open proof obligations；冷却后同一 debt 会重新升级。
- 冷却按 8/16/24 turn 有界退避，避免反复用 3-4 个模型回合撞同一 bookkeeping 门。
- 用 R108 真实失败 state 回放新逻辑：原失败分支现在保持 `terminal_status=""`、记录 6 个 deferred candidates、进入 8-turn cooldown，不再终结整个 Host run。

R109 随后用于验证 breadth 修复。它在真实运行中触发过一次 breadth cooldown，但 Host 继续工作到 turn 76；最终得到 12 条 unique confirmed、159 个 evidence refs、core recall 100%、endpoint coverage 97.3%、confirmed classes 9，hypothesis closure 93.8%，Host cache 84.13%、prompt median 66,048、87 Host model calls，证明 R108 的 breadth 致命失败已实际消除。R109 的剩余失败来自另一类通用故障域：

- turn 74–76 出现连续 provider/格式异常：无 JSON、无效 applicability、`execute_tools` 空调用；
- 连续 contract repair 再次把仍有 open proof obligations 的 Host session 终止；
- 这不是覆盖 gate 回归，也不是模型没有产出证据。

已增加有界通用恢复周期：

- 连续 malformed output 达到 repair 上限后，最多启动 2 次 `contract_recovery_checkpoint`；
- 恢复时清空 consecutive failure streak、重新启用正常 tool loop，并保留全部 evidence/open obligations；
- 每次恢复要求返回一个 provider-native tool call 或一个有效 control decision；
- 两次恢复都耗尽后才 fail-closed，避免无限重试。
- Host normal/repair/settlement 只要暴露了 callable tools，就使用 `tool_choice=required`；不兼容网关仍保留一次 `auto` 回退。Host 决策本来就必须是 native target/control call，禁止纯 prose 作为正常决策入口。

R109 真实失败 state 回放显示：turn 76 的原终止点现在保持 `terminal_status=""`、进入 recovery cycle 1，不再终止会话。

针对 R109 暴露的 prompt 增长又做两项不增加 compaction 的优化：

- claim-repair 回合重新强制 16K 绝对上限；超过时只丢可由 `netsec://current-context` 重取的派生摘要，不丢 claim/evidence/mutation/required-action 合同。
- coverage checkpoint 与 starvation escalation 不再反复携带完整 proof-lane 对象，只保留 kind/class/endpoint/method/parameter/basis；可执行能力合同仍由当前工作板的 `required_coverage_actions`/`proof_frontier` 提供。
- claim-ready 窗口从 8 条降到 4 条。模型单批最多提交 2 条，4 条足够轮转，其余可从完整 context resource 读取，避免每个 prompt 重复携带过多候选。

### 故障域不变量

这两次真实失败暴露的共同问题是：平台把“合同没有立刻满足”错误等同于“任务必须失败”。后续修改必须遵守以下不变量：

| 故障类型 | 正确处理 | 禁止行为 |
| --- | --- | --- |
| Scope、授权、destructive/risk 边界 | fail-closed，立即阻止动作 | 不得靠重试绕过 |
| Coverage breadth bookkeeping | 纠正、隔离 candidate、bounded cooldown，保留 debt | 不得杀死仍有 live proof 的 Host |
| Provider 无 JSON、截断、tool-call 格式异常 | bounded recovery + 简化下一动作 | 不得把一次格式抖动当漏洞证明失败 |
| Claim schema/证据绑定错误 | 有界 claim repair，只修受影响 claim | 不得重跑整个目标或丢弃其他证据 |
| 单个 proof lane 缺证据 | 该 claim cooldown，继续其他 surface | 不得终止整个 session |
| 真正没有 open/live work 且 frontier clean | 提交 Judge 或正常 finish | 不得无限 recovery |
| Recovery 预算耗尽 | truthful partial / contract-repair outcome | 不得伪装成 completed |

实现约束：

- 所有 open obligations 都算 live work；不能只把非 `target_review` obligation 当成可恢复对象。
- Coverage debt 只能被证据或明确 disposition 关闭，不能被 cooldown 清除。
- Recovery 次数必须有界并持久化，防止 provider 持续性故障造成无限模型调用。
- 新增任何“失败并终止 run”的分支前，必须先说明它属于哪个故障域、为什么不可恢复，并补充混合长链回归测试。

## 跨 run 回归对照

| Run | Findings | Turns | Tool calls | Contract failures | Debt | Cache | Cost |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| R95 | 14 | 114 | 245 | 8 | 35 | 83.0% | $0.895 |
| R97 | 10 | 108 | 120 | 13 | 47 | 93.1% | $0.366 |
| R100 | 10 | 102 | 156 | 11 | 18 | 85.8% | $0.473 |
| R101 | 6 | 108 | 136 | 25 | 32 | 89.2% | $0.324 |
| R102 | 11 | 106 | 174 | 18 | 35 | 88.1% | $0.411 |
| R103 | 7 | 120 | 226 | 13 | 34 | 87.7% | $0.527 |
| R104 | 12 | 108 | 155 | 32 | 27 | 88.6% | $0.421 |

R101 与 R100 使用同一 Host 主形态，但 R101 多出 14 次契约修复，最终少 4 条确认。缺失项为 blind SQLi、stored XSS、DOM XSS 和认证边界；其中 stored/DOM XSS 已在 R100 验证成立。该后退与空 claim 错误分类不一致导致的 11 次重复提交直接吻合，不是能力设计本身倒退。

用 R101 保存的真实工具结果离线回放新的 differential 提取器，成功恢复 5 组证据差异：command injection、brute-force/auth、SQLi、blind SQLi、LFI。说明 blind SQLi 和认证边界当时已经产生了可判定差异，只是没有被结构化为可直接消费的 proof fact。

## 本轮已收口

| 问题 | 根因 | 状态 |
| --- | --- | --- |
| 空 claim 连续重复 | 实际错误名为 `submit_claims_requires_non_empty_claim_submissions`，修复分支却匹配另一条文案 | 已修：统一错误识别并进入单回合 control-only repair |
| Claim 表结构漂移 | 模型可能返回嵌套对象、单数键或 JSON 字符串 | 已修：递归归一化，不凭空生成 claim 内容 |
| Control action 不走原生 tool | 自由 JSON 与目标 tools 混在同一大 schema 中 | 已修：control repair/settlement 使用 control tools，并优先 `tool_choice=required`，不兼容时回退 `auto` |
| 工具清单膨胀 | 每回合常驻 23 个 schema，约 3.3 万字符 | 已修：常驻工具收敛到 13 个；长尾通过 tool_search/tool_detail/tool_call 获取 |
| 观测机制长期未开启 | breadth checkpoint 只提示，不保证下一步产生进度 | 已修：重复 starvation 后，下一步必须产生 hypothesis、surface probe、grounded disposition 或非空 claim |
| accepted 重复义务形成假 debt | `duplicate_of` 未被 canonical ledger 识别 | 已修 |
| 已回滚 mutation 仍形成 debt | 外层 `failed` 覆盖了已验证的 rollback/readback | 已修，并在 resume 时幂等收敛旧记录 |
| 终态与原因不一致 | budget 收尾未覆盖旧 `terminal_reason` | 已修 |
| 英文报告无法生成 | 分段组装一直输出中文标题，校验要求英文标题 | 已修 |
| 重复 artifact read | 同一 artifact 为相邻字段反复 grep；R101 为 31 个 URI 读取 65 次 | 已修：重复读取生成效率 checkpoint，要求消费 typed facts 或合并 regex/range |
| Claim 报告字段合同过松 | `report_fields` 是没有内部字段约束的自由对象 | 已修：原生 submit schema 要求 title/description/risk_level/impact/poc/remediation |
| Judge 自由文本 JSON 漂移 | 无 tool 的 Judge 仍靠提示词保证 JSON | 已修：provider 支持时使用 native JSON object mode |
| 报告事实被空白重试覆盖 | 后一次空 `report_fields` 可覆盖前一次有效 CVSS 等字段 | 已修：非空模型字段优先合并 |
| CVSS 结构化指标丢失 | 组合字符串只进入 vector，score 保持 null | 已修：同时解析 score 与 CVSS 3.1 vector |
| Proof tail 只看 accepted finding | 新 typed evidence 不能证明 tail 有进展 | 已修：typed evidence turn 与 accepted evidence 共同决定有界续段 |
| Curl control/payload 只生成两条普通响应 | 成对请求没有汇总为 differential，模型需重读原始 artifacts | 已修：同 endpoint、method、参数集的响应差异自动生成 `http_differential`，支持跨相邻 tool batch 配对 |
| 未分类 differential 没有 triage 入口 | 新 differential 只有 typed fact，没有进入 evidence opportunity | 已修：保留为无预设 class 的 opportunity，由模型负责归因，平台不猜漏洞类型 |
| 运行指标无法直接定位退化 | 报告缺少 decision mix、contract failure 分类和 prompt/tool-schema 压力读数 | 已修：报告新增 Host runtime health 指标组 |
| Skill/Knowledge 使用显示为 0 | Host state 有 source_usage，但事件投影丢失 loaded skills/source usage | 已修：Host 事件携带 tool/source/skill usage，能力归因进入报告指标 |
| R102 末段重复证明 | accepted 同一 target/method/parameter/class 后，模型用新措辞再次生成 LFI/命令注入 hypothesis | 已修：语义 accepted unit 作为幂等边界；高重叠重述合并为 alias，真正更窄的新命题仍保留 revision |
| R102 空 claim 仍出现 | 非 settlement 状态始终向模型广告 `submit_claims`，即使没有任何 ready obligation | 已修：该动作仅在存在 evidence-ready obligation 时进入 `allowed_decisions`，并保持 control schema 字节稳定以保护缓存 |
| R102 skill/source 报告仍为 0 | runtime-health 只读事件顶层字段，而 Host 决策事件曾只把 source 信息放入 metadata | 已修：agent-turn 事件写顶层 loaded skills/source usage；报告读取兼容旧事件 metadata |

R102 修复部署后，历史事件重放恢复 `wstg-injection`、`source_tools_used=skill`、1 条模型 skill citation；刷新后的全量报告同时满足 `canonical_confirmed_finding_count=11`、`report_ledger_consistent=true`、`export_consistent=true`。

部署提交：`63ae031bf`、`b7f5a5997`、`f9b949173`、`a9e8f40fb`、`fa5917ad8`、`d744b915`、`dd3a2368`、`f88218b8`、`b6b8a00b`、`2928b9a8`、`8edd071a5`、`54380b190`。远端 Host/Worker/报告相关回归：480 passed；指标增量回归：42 passed。

## R102 仍未达标

- 目标在验证中停止监听，35 条 CoverageDebt 中相当一部分是 transport 中断造成的 blocked review；这轮不能用于判断完整覆盖能力。
- 契约修复仍为 18 次，其中空 claim 7 次。新 allowed-decision 边界需要在下一轮验证是否降至 0-1 次，不能仅凭静态测试宣称已消失。
- Cache hit 88.1%，未达到 90% 目标；总 token 10.49M，但成本已降至 $0.411。下一轮重点仍是 `每 confirmed finding 的 uncached token/cost`，不是单看总 token。
- artifact repeat 16 次；同一 artifact 的多字段深读仍有合并空间。
- 4 条候选仍是未证实观察，不应进入 confirmed 统计。
- 强制全量 `report-writer:run?regenerate=true` 在生成 project + mission 文档时可能超过 180 秒；Web UI 使用异步 enqueue，不受此阻塞，但同步维护接口仍应返回 operation/report handle 而不是长时间挂住 HTTP 请求。

## 环境恢复与 preflight 收口

- R102 的 target_unreachable 根因不是 DVWA 崩溃。Windows 主机上的 `netsec-lab-dvwa` 容器持续运行且 9100 正常；失效的是 Windows -> Kali 的 SSH reverse tunnel，Agent 实际使用的 Kali `127.0.0.1:9100` 因此断开。
- 已执行 DVWA 官方 setup reset，验证 `admin/password` 登录；上传目录文件数为 0。
- 新增 `scripts/start_dvwa_tunnel.ps1`，使用 keepalive、ExitOnForwardFailure 和隐藏后台进程恢复并验证控制面路径。
- `check_dvwa_preflight.ps1` 现在分别验证 Windows 直连靶场和控制面实际路径，避免“Windows 能访问但 Kali 不能访问”的假阳性。
- preflight 的 scratch engagement 在删除前会取消非终态 runtime task/Host run。此前失败 preflight 直接删除 engagement，会让已 claim 的内存 lane future 失去轮询清理，导致 `active_lane_count=1` 直到控制面重启。
- 当前复验：VM path 200、control-plane path 200、DVWA login established、daemon `active_run_count=0`、`active_lane_count=0`、`has_ready=false`、active leases 0，scratch engagement 已删除。

## 十项系统收口

| # | 问题 | 本轮修正 | 验收 |
| --- | --- | --- | --- |
| 1 | coverage 与 target_review 阻塞冲突 | completion policy 成为 target review、finish、terminal guard 共用的唯一 blocking/deferrable 分类 | deferred static debt 可正常 finish；真实 input/mechanism/proof 仍阻塞 |
| 2 | 静态 visited surface 先 defer 后又阻塞 | `visited_without_surface_review` 在所有 completion 路径统一归入 deferrable | target review 和正常 finish 都有对应合同测试 |
| 3 | coverage 双计数 | 模型上下文直接读取 canonical ledger summary；full count 与 compact actionable rows 分离 | context count 与 canonical surface/input/endpoint debt 相等 |
| 4 | 空 claim / 合同漂移 | submit 仅在 ready obligation 下广告；native control schema 明确禁止空 claim、空 record 和 unsafe finish | 已有 7 次 R102 回归样本约束；新 run 继续观察 repair 数 |
| 5 | 偏向耗完 proof budget | convergence 窗口从最后 20% 提前到最后 25%；safe frontier 明确给出 `finish_readiness` | contract run 可以 `finished` + deferred debt 正常结束 |
| 6 | 上下文与重复调用成本 | canonical debt 使用紧凑行；input debt 不再在两个列表重复；更早收敛减少后续模型轮次 | 900k 窗口下 volatile context 边界测试仍通过 |
| 7 | 工具 / skill / MCP 能力使用 | 保留核心专业工具常驻，长尾走 tool_search/tool_detail/tool_call；skill/source attribution 进入可读指标 | 不强制固定工具顺序；R102 skill/source 显示已恢复 |
| 8 | report writer 重复 mission 生成 | project writer 只生成 cross-mission project reports；mission reports 由各自边界 writer 负责 | 强制 regenerate 不再重复四次 mission model calls |
| 9 | 删除 engagement 后 stale lane | daemon 每轮删除无 live engagement 的 orphan lane/run future 记账；preflight 删除前先取消任务 | orphan future 单元测试和 preflight 复验通过 |
| 10 | 进程无自恢复 | Kali 增加每分钟 cron supervisor；Windows 增加每分钟 DVWA tunnel scheduled task | `ensure_control_plane.sh`、scheduled task、preflight 均实测通过 |

新 completion reducer 对历史终态离线回放的 blocking/deferred 结果：

| Run | Blocking | Deferred | 主要 blocking |
| --- | ---: | ---: | --- |
| R95 | 6 | 28 | mechanism 5、mutation 1 |
| R100 | 6 | 11 | evidence_triage 4、mutation 2 |
| R101 | 19 | 12 | endpoint_visit 3、evidence_triage 3、mechanism 5、mutation 1、surface_review 7 |
| R102 | 22 | 12 | evidence_triage 7、mechanism 1、proof 1、surface_review 12、target_unreachable 1 |

这说明新实现已经消除“28 个静态页面必然阻止结束”的问题，同时没有把真实的 mutation、triage 或未验证 mechanism 洗成完成。R100 仍不能直接 finish，因为存在 4 条 evidence triage 和 2 条未恢复 mutation；后续真实 run 应优先清这些 blocking，而不是继续遍历静态页面。

本轮代码部署提交：`29d05c9d2`、`efdbedaa2`。远端同一 Kali `.venv` 聚合回归：580 passed；DVWA/control-plane/daemon/preflight 全链路复验通过。

## 已知债务收口结论

1. 证据消费：成对 curl 的 differential、跨 batch 配对、未分类 opportunity 和重复读取 checkpoint 均已实现；R101 的真实工具结果可恢复 blind SQLi 与认证差异。
2. Closure 调度：80% 窗口只产生 advisory checkpoint，不冻结工具；实际冻结仍在 proof limit，且 proof tail 会依据 accepted evidence/typed evidence 和剩余债务有界续段。R97/R100 在同一窗口下均达到 10 条，未发现该窗口是 R101 后退的原因。
3. 攻击面 starvation：已升级为可修复硬合同，下一步必须产生 hypothesis、surface probe、grounded disposition 或非空 claim。
4. 工具选择：capability contract 和 resident specialist tools 保留为提示；generic HTTP 在证据足够时仍是合法 fallback，不强制工具顺序，避免重新引入固定 lane。
5. 指标：decision mix、contract failure signature、prompt/tool schema、tool choice、source/skill attribution 已进入报告。repair 的精确逐调用 token 归因仍需用后续 run 的指标验证，但不再影响运行合同。

当前没有已确认的、可复现的 R101 合同 blocker 需要继续在本地静态修复；下一阶段应以合同回放和一次干净完整 run 验证上述闭环。

## 下一次完整验收门槛

- 不允许已知契约错误反复重试；同一 signature 的无效重复不超过 1 次。
- Host 不使用 DVWA 特判，未出现固定输入 × 漏洞类矩阵。
- 96 回合内优先完成已观测 live mechanisms；预算不足时必须给出真实 CoverageDebt。
- DVWA 适用漏洞目标 9-10 条 confirmed，至少覆盖 SQLi、盲 SQLi、命令注入、LFI、上传、reflected/stored/DOM XSS、CSRF 和认证边界。
- 每项 confirmed 有 target-bound evidence、判定记录、模型撰写报告字段和可复现 PoC。
- Cache hit 目标不低于 90%；`resource_read` 占工具调用比例低于 35%。
- canonical finding、verdict、API、报告和 UI 必须一致，不出现 accepted 结论被静默丢失。

## R110 反馈基线（2026-11-16）

Engagement：`eng_r110_dvwa_20261116`。该 run 已自然结束为
`succeeded / finished`，但报告为 truthful partial，整体验收仍为 FAIL。

- confirmed findings：14，外置 oracle 去重后仍为 14，重复 0。
- 核心 DVWA recall：6/6；扩展 recall：3/6；endpoint coverage：93.18%。
- Host turns：107；Host model calls：120；成本约 `$0.4598`。
- provider cache：82.94%；prompt token median：约 61,887（scorecard 口径）。
- transcript compaction：2；结束时无活动任务和租约。
- CoverageDebt：38，其中 visited static surface review 24 条为 deferrable。
- 21 次 model-contract recovery；turns 99–101 出现同一 action intent 重复。

R110 回答了“是否只会做工程”这一问题：主能力路径成立，且 oracle 认为 finding
唯一、证据绑定完整。剩余失败集中在证明合同、覆盖批处理、action loop、上下文
增量、报告观察窗口和成本效率，不应通过增加漏洞类硬编码或降低验收阈值解决。

## R110 收敛改造

1. **Effect-first ProofPlan**
   - 新增 `proof_plan.py`，把机制、effect、必需证据、候选工具和 skill 组成可执行合同。
   - 强观测不再自动成为 claim-ready opportunity。只有必需证据与 one-of 证据都满足时
     才进入 settlement claim triage。
   - 未满足时保留 `missing_evidence`、`candidate_tools`、`next_action`，例如 XSS
     仅有 `http_differential` 会明确要求 `browser_execution`，不再强迫提交不支持结论。
   - claim-ready 现在按 evidence_ref 分组判定，不能用一个未引用的 sibling evidence 补足
     当前 claim 的合同；ready 行同时带出可共同满足合同的 exact refs。
   - typed fact 与 opportunity 现在保留 request method。GET 观察不能满足 POST/state-change
     obligation；同一 target/evidence kind 但 transport 不匹配时会在 Judge 前 fail closed。
2. **CoverageDebt 页面级批处理**
   - 同一 endpoint/method/basis 的多 input review debt 合并为一个处置项。
   - 所有 input unit 仍保留在 `metadata.units`，不减少真实覆盖数量。
3. **No-progress action breaker**
   - 完全相同的 tool batch 且 domain/typed ledger 无进展时，不再把问题升级成
     contract failure；该批次不执行，向模型返回换策略指令，并计入
     `decision_loop_breaker_count`。
   - `arguments.intentional_refresh=true` 可执行有明确理由的刷新。
   - 已经成功执行过的同一 exact action 在下一回合即断路；失败重试仍允许有界重试。
   - resident tool schema 直接声明 mutating curl/browser 必须走
     `http_state_change_workflow`，减少“先执行、再因参数策略被拒”的无效调用。
4. **上下文与缓存增量收敛**
   - transcript replay anchor 从 2 个降为 1 个；当前 typed workboard 已是动态状态真相。
   - 单回合 workboard 硬上限从 16K 收紧到 15.5K 字符；历史 tool arguments 上限从
     600 降到 480 字符；历史决策原因从 320 降到 240，工具摘要从 500 降到 450。
   - 保留 316.8K transcript 水位。R110 offline prefix replay 显示 append-only 预测
     cache 为 96.14%，实际 85.65% 的损失主要来自 3 次 middle rewrite；继续压低水位
     会增加 rewrite，方向错误。
5. **离线验收门**
   - 新增 `scripts/host_contract_replay.py`：不调用模型，检查 turn 顺序、
     非模型决策、终态复活、accept 无证据、重复 finding、最终终态，并输出
     findings/turns/calls/cache/prompt/debt。
   - R110 基线保存为 `docs/history/runs/r110-host-regression-baseline.json`。任何新结果不得低于
     14 findings，或回退超过 R110 的 turns/calls/cache/prompt/debt 门槛。
   - R110 自包含 golden trace 保存为 `docs/history/runs/r110-host-contract-trace.json.gz`，包含
     107 个 Host turn 的决策/状态迁移、工具摘要、Judge/finding/debt 与成本读数，
     不包含原始响应正文；导出使用固定 gzip mtime，可作为确定性回归 fixture。
6. **报告观察窗口**
   - acceptance scorecard 默认等待 active Report Writer 完成后再采样，避免把
     “Host 已 terminal、报告仍在生成”的几十秒窗口误判为残留活动任务。
   - agent-runtime snapshot 增加 `report_writer_pending_count` 和 `report_pending`，
     UI/验收不再只能从通用 `active_task_count` 猜测报告阶段。

7. **证据缺口能力卡**
   - ProofPlan 现同时输出 `capability_card`，明确 evidence gap、候选工具、方法论 Skill、
     前置条件、清理要求和风险边界。
   - 能力选择由缺失证据驱动；例如 client execution 要求浏览器会话，state change
     要求 rollback/readback，upload 要求 artifact 清理，不再靠固定工具顺序或目标类名矩阵。

R110 组件归因当前为：Host Agent 107 calls / 8.06M prompt / 85.62% cache；
Evidence Judge 24 calls / 408K prompt / 31.71% cache；Web Surface 4 calls /
87.6K prompt / 88.0% cache。Judge 仍是下一个明确的缓存与耗时优化点，不能用
Host cache 或整体平均掩盖。

Judge 已改为最多 2 条 claim 一个 bounded call：仍低于曾导致输出截断的 8 条批量，
但可把同一 target state 下的稀疏 Judge 调用数近半，并复用相同 stable prefix。
每次 Judge 模型调用现在记录 `claim_batch_size` 和 `judge_stable_prefix_sha`，
后续 run 可区分真实 prefix 变化与 provider 缓存过期。
批量输出若一条合法、一条合同错误，最终恢复会逐条复验：合法 verdict 保留，错误行单独
降级为 needs_evidence；不能再用一条坏 JSON row 把同批另一条独立结论一起丢掉。
`report_pending` 同时覆盖 planned/ready/running/waiting/deferred/blocked；
deferred/blocked 通过 `report_writer_blocked_count` 单独暴露，不再伪装成“无报告任务”。
scorecard 新增 C07/C08 生命周期硬门：report_pending 或 blocked Report Writer 存在时，
即使没有通用 active task，也不能把旧报告当作本次 run 的当前终态。

离线门命令：

```bash
python scripts/host_contract_replay.py <engagement> \
  --base-url http://127.0.0.1:18000 \
  --baseline-json docs/history/runs/r110-host-regression-baseline.json \
  --strict
```

当前仍未宣称成熟。真实 run 前必须满足：本地 Host/context/worker/ledger/replay
回归全部通过，R110 基线不回退，且下一轮真实指标至少不差于 R110；是否继续收紧
turns、cache 和 prompt 目标，以真实事件的 cache-prefix replay 为准，而不是靠压缩
次数或静态阈值猜测。

## R111 能力回退与根因收口（2026-11-17）

Engagement：`eng_r111_dvwa_20261116`
Host run：`host_asset_url_798054e338c75cb22395_handoff_7690eac0a95199fb`

R111 自然 finished，但不能验收：

| 指标 | R110 | R111 | 判定 |
| --- | ---: | ---: | --- |
| Confirmed findings | 14 | 7 | 回退 |
| Core recall | 100% | 50% | 回退 |
| Turns | 107 | 105 | 略降，但无效 |
| Calls | 120 | 116 | 略降，但无效 |
| Cache | 82.94% | 81.02% | 回退 |
| Contract failures | - | 21 | 未达标 |
| Coverage debt | - | 42 | 未达标 |
| Cost | $0.4598 | $0.4499 | 不是改进证据 |

R111 明确漏掉 canonical SQLi、file upload 和 setup exposure。离线事实表明这不全是
发现能力缺失：

1. 一个过宽 SQLi claim 同时包含已证明的 error/boolean 行为与未证明的取数、哈希破解和
   横向影响。Judge 正确拒绝了过宽结论，但系统没有保存“核心成立、影响过宽”的窄修订
   工作，最终整条 SQLi finding 丢失。
2. weak-session 已 accepted 后，模型在同一回合生成了另一 hypothesis/obligation 别名。
   平台只把旧 hypothesis 投影为 accepted，却保留旧 ready obligation，随后别名再次
   Judge 成 needs_evidence，造成 accepted→needs_evidence→accepted 的“终态复活”。
3. upload 的 state-change 回执只有 HTTP 200 与页面 marker 断言，响应正文实际写着
   “Your image was not uploaded”，但仍被记成 change verified。
4. setup exposure 与多个目录 listing 进入 evidence triage，但较低优先级和预算收尾
   使其没有被归因。
5. 22 条 `visited_without_surface_review` 把“成功访问页面”变成逐 URL 强制作业，污染
   真实 proof/mechanism debt，并扩大结算长尾。
6. Judge evidence catalog 位于稳定前缀内且随证据增长，R111 记录到 13 次 prefix 变化；
   Judge cache 仅 27.02%，几乎都是单 claim call。

本轮代码合同：

| 根因 | 新合同 | 回归 |
| --- | --- | --- |
| accepted 终态被别名回写 | 提交前合并同表面 rephrasing；Judge 后关闭同源 open alias；终态 hypothesis 冲突 verdict 只记 duplicate，不回写 | 新增 weak-session 别名链与 terminal guard 单测 |
| 宽 claim 整条丢失 | Judge 可返回 `supported_core`；finding 被 needs_evidence/refuted 时创建一个模型必须填写 claim 的 revision obligation，失败一次后转 limitation | 新增 SQLi 过宽 claim、revision submission 与有界重试单测 |
| weak_session 参数污染 | cookie/session claim 不再从同源任意 form 参数推导 method/parameter | 新增 R111 参数污染回归 |
| HTTP 200 伪写入 | state-change 的 change/rollback/readback 必须有内容断言；status-only workflow 在发请求前 rejected | 新增 R111 “Your image was not uploaded” 形态回归 |
| 静态访问伪债务 | 所有 input/mechanism/proof/mutation/triage debt 保留，但同一 origin/method 的成功静态访问合并成一个 cohort review debt，units 不丢失 | 使用 R111 当前 state 重算 debt 42→22 |
| Judge prefix 抖动 | evidence catalog 按 16 条持久封存为 append-only checkpoint，typed fact prune 后仍不变；未封存事实留在 claim tail | 新增跨 checkpoint、fact prune prefix 稳定性测试 |
| setup 被低优先级淹没 | setup exposure 提升到与直接可行动证据同层级，仍由模型归因 | 现有优先级回归更新 |

当前 R111 历史事件回放仍会显示 turn 56–58 的 terminal resurrection，因为回放工具检查的是
已经落盘的历史迁移，不追改旧 run。新代码只能通过定向合同测试和后续状态投影验证；
下一次真实 run 才可证明这些合同在模型真实决策链中生效。
R111 的 sanitized golden trace 保存在 `docs/history/runs/r111-host-contract-trace.json.gz`，用于
后续离线回归和失败模式复现，不作为通过基线。

### 当前判断

- 已解决的是“状态为什么会污染”“过宽 claim 为什么会丢核心”“status-only 为什么会伪写入”
  和“Judge 前缀为什么反复变化”的机制，而不是只补 DVWA 特例。
- 尚未证明的是新代码在完整模型链路中的 recall、覆盖、缓存和轮次不会回退。R110 的 14
  findings / 100% core recall 仍是下限。
- 本地核心聚合为 `581 passed`；最终 `tests/unit` 全量为 `4267 passed, 4 skipped`；
  Ruff、compileall 和 `git diff --check` 全部通过。
- 全量门额外发现 payload library 同路径、同大小、快速重写会因 mtime 粒度命中 stale
  cache；缓存签名已改为 exact-byte SHA-256，并单独回归通过。
- 本地提交：`3ea190101`（terminal/cache 收口）、`6dae52f5e`（run-gate 记录）、
  `af779151f`（proof evidence 与 request transport 绑定）。
- Kali 同步后 Host/transport/runtime guard 聚合 `365 passed`；control-plane 已重启，worker running、
  active runs/lanes/leases 为 0、has_ready=false。
- DVWA preflight 通过；Kali 工具 preflight `PASS=19 FAIL=0`，Chromium driver 可用，
  `/hackable/uploads/` 目录为空。
- 下一轮 run 前只允许 clean acceptance；任何本地/远端核心回归失败都不得启动真实 run。

## R112 clean acceptance（2026-11-17）

Engagement：`eng_r112_dvwa_20261117`
Host run：`host_asset_url_798054e338c75cb22395_handoff_f01a054b3b906527`

R112 是修复后的首次干净验收，Stage1、handoff 和 Host 均自动启动，无人工 gate。
结果是**不合格**：

| 指标 | R110 | R112 | 判定 |
| --- | ---: | ---: | --- |
| Host 终态 | succeeded/finished | failed/contract_repair_exhausted | 回退 |
| Confirmed findings | 14 | 11 | 低于 R110 下限 |
| Core recall | 100% | 83.33%（5/6） | 回退 |
| Extended recall | 100% | 0% | 回退 |
| Host turns / calls | 107 / 120 | 88 / 95 | 改善 |
| Cache | 82.94% | 83.12% | 略改善，仍低于 90% |
| Prompt median | 61,887 | 77,619 | 回退 |
| Contract failures | - | 26 | 未达标 |
| Judge calls / cache | 24 / 31.71% | 12 / 37.76% | 改善 |
| Judge prefix changes | - | 2 | 明显改善 |

已确认：command injection、SQLi、reflected XSS、LFI、file upload、blind SQLi、
weak session、directory/source exposure。Oracle 对 11 条 finding 的证据绑定率为
100%，surface observation misclassification 为 0。

缺失：setup exposure、stored XSS、CSRF、brute-force、source-viewer traversal、
upload directory listing。另有三条同 root target 的 weak-session finding，实际是同一
cookie 弱点的多个参数表示，后续仍需统一语义去重。

R112 的直接失败点：

- turn 81–84 在同一 xss_s proof/repair 上重复决策；
- turn 85 的 POST state-change workflow 成功后，模型仍没有获得该 obligation 所需的
  browser-execution 终态；
- 后续 provider 返回 `execute_tools` 但原生 tool call 为 0；该路径绕过 action breaker，
  连续 5 次后 `failure_signature=execute_tools_without_calls`，触发
  `coverage_contract_repair_exhausted`；
- `decision_loop_breaker_count=0`，说明 breaker 仍未覆盖“模型文本声明 execute_tools、
  实际没有 native call”的 contract-recovery 路径；
- Host 仍有 22 条真实 debt：mechanism 11、evidence triage 6、proof 2、surface 2、
  mutation 1。

运行后无 active task/lease，Report Writer 最终完成；报告仍按真实 failed/partial 语义生成。
DVWA upload 目录已恢复为空。产物：

- `docs/history/runs/r112-host-contract-trace.json.gz`
- `docs/history/runs/r112-dvwa-oracle.json`
- `docs/history/runs/r112-acceptance-scorecard.md`

本轮没有在运行中修改代码，也没有自动启动第二次 run。

## R112 修复后离线收口（2026-11-17）

R112 历史结果不回写、不美化，仍以真实
`failed/contract_repair_exhausted`、11 findings 作为失败轨迹。修复后新增的合同测试和离线
回归用于证明产生该失败的路径已经关闭，不能替代下一次真实 run 的能力验收。

本轮关闭的通用机制：

| 问题 | 收口方式 | 回归证据 |
| --- | --- | --- |
| provider 返回文本 `execute_tools` 但 native call 为 0 | 第一次有界恢复，第二次冻结工具进入 settlement，第三次 truthful partial finish；有效 native call 重置计数 | no-call、settlement、持久 no-call runner 测试 |
| stored POST XSS 把 GET 浏览器执行当成完整写入证明 | 把 browser/readback/cookie 作为效果证据，把 state write 单独校验；按 claim parameter 识别 POST-only surface | POST write + GET execution 通过；GET-only 和同 URL 无关 GET 字段被拒绝 |
| 成功动作的截断参数让重复 breaker 失效 | 优先使用完整 `argument_fingerprint`，不再从截断 arguments 重建键 | 截断 state-change 成功后重复动作立即断路 |
| weak-session 同一 cookie 被表单字段重复表示 | resource-level finding identity 忽略偶然参数，保留 target/class/evidence 身份 | 三个参数形态归并为一条；不同资源仍由 target 区分 |
| setup/listing/readback/upload 强证据未自动形成 triage 入口 | 只提升为 claim-ready opportunity，最终漏洞仍由模型 claim 与 Judge 决定 | setup exposure、upload pair、directory 等合同测试 |
| 每回合持久化新 workboard 导致 context 护城河失效 | 只保留一个 append-only replay anchor，动态状态仍是尾部 typed workboard | R112 持久 transcript 180→150 messages，估算 282,984→102,643 tokens |
| Stage-1 observation 被误算成非法 Judge verdict | 显式 `claim_kind=observation` 优先，不计入 Judge dialect 违例 | R112 离线重算 illegal rows 10→0 |
| R112 暴露的 UI/策略合同缺口 | 合同耗尽动作中文化；报告使用“主机深测智能体”；策略不再点名未驻留工具 | guard、i18n、TypeScript 均通过 |

本轮实现门结果：

- `tests/unit`：`4279 passed, 4 skipped`；仅保留 3 个已知 Pydantic collection warning。
- guard：`166 passed`。
- 受影响 Host/context/worker/ledger/dialect 聚合：`526 passed`。
- R110 strict replay：14 findings、`invariants_pass=true`、`baseline_failures=[]`。
- Ruff、compileall、`git diff --check` 通过；前端 i18n contract 和 TypeScript typecheck 通过。
- R112 历史 trace 仍显示原失败和 turn-order 违例，这是不可改写的观测记录，不是新代码回归。
- Kali 只同步上述提交涉及的 13 个文件，远端 `git hash-object` 与本地 blob 逐个一致，
  同步前原文件已备份到 `/tmp/netsec-pre-4444f7ac6.tar.gz`。
- Kali 定向 Host/context/worker/ledger/Judge/guard 回归 `539 passed`；控制面已用同步后的
  代码重启，worker running，active host/run/lane、claimed task 均为 0，`has_ready=false`。
- DVWA preflight 通过，lab login 建立会话且活动 lease 为 0；Kali 工具 preflight
  `PASS=19 FAIL=0`，browser driver 可用，upload 目录为空。
- 起 run 审计又发现并退役了仍导入 `legacy_workspace_projector` 的不可运行维护脚本；
  generic-runtime guard 现在同时扫描 `services/` 与 `scripts/`，本地/Kali 回归通过。
- Kali 运行时源码/配置全量比对 342 个文件与本地提交 blob 完全一致，
  `missing=0 / mismatch=0 / extras=0`。最终离线门判定为 **GO**：只允许启动一次干净
  acceptance run，并以 R110 的 findings、core recall、证据绑定、终态和成本 ratchet 验收。

当前结论：R112 的直接故障链已从设计和实现上收口，具备进入下一次干净验收 run 的离线实现门；
但在新 run 证明 findings 不低于 R110、core recall 恢复 100%、缓存/上下文与合同失败率达到门槛
之前，不宣称系统能力已经达标。

## R113 clean acceptance 与问题收口（2026-11-17）

Engagement：`eng_r113_dvwa_20261117`
Host run：`host_asset_url_bafd3a744caf88caff06_handoff_28c49189dbc15292`

R113 的 Host 正常 `succeeded/finished`，没有再次出现 `budget_exhausted` 或
`contract_repair_exhausted`。但它仍未通过能力 ratchet：

| 指标 | R110 | R113 | 判定 |
| --- | ---: | ---: | --- |
| Confirmed findings | 14 | 13 | 回退 |
| Classes | 9 | 9 | 持平 |
| Core recall | 100% | 83.33% | 回退，setup exposure 缺失 |
| Extended recall | 100% | 50%（修正 oracle 后） | 回退 |
| Host turns / calls | 107 / 120 | 107 / 119 | call 略改善，turns 未改善 |
| Cache | 82.94% | 90.88% | 达标 |
| Prompt median | 61,887 | 97,832 | 回退 |
| Contract failures | 21 | 21 | 未改善 |
| Evidence binding | 100% | 100% | 达标 |
| Duplicate findings | 0 | 0 | 达标 |

R113 的直接问题与修复：

| 问题 | 根因 | 收口 |
| --- | --- | --- |
| Report Writer `model_body_missing` | 生成内容引用了 `eng_` 等内部标识符，验证器把整份报告丢弃 | model-authored body 先做有界内部标识符替换，再执行 forbidden/schema 验证；不会丢弃正文 |
| setup/upload listing 明有证据却不 claim-ready | opportunity 的 `fact_kinds` 与 `ref -> kind` 索引不一致，旧事实裁剪后 proof plan 看不到 synthetic signal | 持久化 synthetic fact refs，并在旧记录加载时把 opportunity 自身 fact-kind 修复到 ref index |
| feroxbuster / dirsearch 失败 | inline wordlist 被当作路径；dirsearch 使用不存在的 `--format` | 通用 content-discovery builder 支持 inline wordlist 临时文件、正确的 `-e` 和 `--full-url`，同时保留路径/shell 安全检查 |
| surface review 批量拒绝 | 模型使用 `target/observations/explanation` 等语义别名 | 接受兼容别名，并从 basis 恢复 `ev_*` evidence refs；prompt 给出精确记录模板 |
| source viewer 没有被推断路径机制 | documentation selector 同时屏蔽了 SQLi 和 path traversal | 继续阻止错误 SQLi，但生成通用 path-traversal review candidate |
| `toolenv_*` resource 读取 404 | model 把 evidence-backed result 缩写成 `toolenv_<digest>` | 精确解析到 `ev_tool_<digest>` 和其 artifact，不再要求重试 |
| 97.8K prompt median | 316K transcript watermark 在 107 turns 内几乎不触发 | 900K context profile 下 transcript ceiling 调整为 96K，预计一次或两次缓存前缀重写，而非高频压缩 |
| 全量测试 access violation | TestClient lifespan 退出后 knowledge reindex 线程仍存活 | lifespan shutdown 设置 stop event 后显式 join，隔离测试从 59 秒恢复为 8 秒并通过全量套件 |

修复后的门：

- `tests/unit`：`4285 passed, 4 skipped`。
- guard：`166 passed`。
- 受影响报告/工具/Host/resource/oracle 聚合全部通过。
- Ruff、compileall、`git diff --check` 通过。
- R113 历史 trace、oracle 和 scorecard 保留为失败基线；不把修复后的重算结果写回历史报告。
- R113 报告已在实际控制面重生成成功：results `reportdoc_b4e56624af88673b79c0:r1`、
  audit `reportdoc_1dbe9fb01d228bec9fe3:r1`，`report_pending=false` 且无阻塞任务。
- 使用修正后的外置 oracle，R113 的 brute-force 与 root-origin weak-session 被正确计入；
  extended recall 由 16.7% 修正为 50%，仍有 setup、stored XSS、source-viewer traversal 和
  upload-directory finding 未覆盖。
- 修复后 scorecard 从 0.75 提升到 0.79，C（Host/Report 生命周期）转为 PASS；总体仍 FAIL，
  原因是 coverage、prompt/turn 成本和 knowledge attribution，不应提前宣称达标。

当前仍需一次新 acceptance run 验证 prompt median、contract failures、setup/upload-listing 提升和整体 recall。

## R114 clean acceptance 与合同冲突修复（2026-11-17）

Engagement：`eng_r114_dvwa_20261117`

R114 验证了 R113 的部分修复确实生效：

- Stage1 不再出现 feroxbuster/dirsearch wordlist adapter 失败。
- Report Writer 最终完成，没有再次出现 `model_body_missing`。
- endpoint coverage 达到 100%，证据绑定 100%，无重复 finding。
- prompt median 从 97,832 降到 54,907；发生 1 次 compaction，transcript 从 96.7K token 压到 14.2K。

但 Host 在 turn 66 以 `contract_repair_exhausted` 结束，只有 8 findings、core recall 66.67%：

| 指标 | R110 | R114 | 判定 |
| --- | ---: | ---: | --- |
| Host 终态 | succeeded | failed/contract_repair_exhausted | 回退 |
| Confirmed findings | 14 | 8 | 回退 |
| Core recall | 100% | 66.67% | 回退 |
| Cache | 82.94% | 82.89% | 回退 |
| Prompt median | 61,887 | 54,907 | 改善 |
| Contract failures | 21 | 14 | 改善但未通过 |

根因不是新漏洞工具，而是两个覆盖状态合同互相冲突：

1. `_synchronize_target_review_obligation` 在 coverage 完成时把 target review 设为 accepted，
   后续发现新 debt 又改回 testing；R114 replay 因此记录 65 次终态复活。
2. `coverage_lane_starvation_ignored` 只有在存在非-target-review proof obligation 时才允许
   延后 breadth gate。R114 的 proof obligations 已陆续终态，只剩 target review 和真实
   input-review candidates，结果平台把整个 Host session 判死，而不是继续 candidates。

已修复：

- target review 的 accepted/refuted/inconclusive/not_attempted 终态不再被 coverage sync 改写；
  新 debt 仍独立阻塞 finish，不需要复活旧 obligation。
- `coverage_lane_starvation_ignored` 在非 settlement 阶段始终把 breadth candidates 放入有界
  cooldown，而不是因为缺少 proof obligation 结束 session。
- 新增两个 fail-first 合同测试，Host/context/worker/coverage 聚合 `501 passed`；Ruff 通过。

R114 的历史 scorecard、oracle 与 trace 保留为失败基线：

- `docs/history/runs/r114-acceptance-scorecard.md`
- `docs/history/runs/r114-dvwa-oracle.json`
- `docs/history/runs/r114-host-contract-trace.json.gz`

当前结论：仍为 **NO-GO**。必须在新 run 中验证 breadth gate 不再杀死 target-review-only
session，且 findings/core recall 至少恢复到 R110 ratchet。

## R115 clean acceptance 与重复终态/调度合同修复（2026-11-17）

Engagement：`eng_r115_dvwa_20261117`
Host run：`host_asset_url_bafd3a744caf88caff06_handoff_4fd6a6ceaadd46f6`

R115 验证了 R114 的终态与 breadth 修复，Host 没有再以合同异常失败，并恢复了 setup
exposure、upload directory listing、CSRF、weak session、brute/auth、DOM XSS 等结果：

| 指标 | R110 | R115 | 判定 |
| --- | ---: | ---: | --- |
| Host 终态 | finished | succeeded / finished | 保持 |
| Confirmed findings | 14 | 23 | 提升 |
| Confirmed classes | - | 9 | 保持广度 |
| Core recall | 100% | 83.33% | 回退，缺 file upload |
| Extended recall | 50% | 50% | 未改善 |
| Evidence binding | - | 100% | 通过 |
| Cache | 82.94% | 85.02% | 提升 |
| Prompt median | 61,887 | 62,678 | 略回退 |
| Host turns / calls | 107 / 120 | 111 / 123 | 回退 |
| Contract failures | 21 | 20 | 仍偏高 |
| Duplicate tool ratio | - | 13.7% | WARN |

R115 的失败不是新的漏洞推理能力问题，而是两个通用状态合同仍允许无效回合累积：

1. 一个 revision obligation 在 turn 88 已经 accepted，但模型在 turn 88–103 继续用变化的
   evidence refs、report prose 和 alias 重交同一终态。旧断路器只比较精确原始 batch，
   因而每个证据引用变化都绕开指纹，累计消耗 16 个回合并挤压 upload、stored XSS 和
   source-viewer traversal 的证明时间。
2. 20 次 contract failure 中有 12 次是 `coverage_lane_starvation_ignored`。这实际是平台
   把“广度调度没有按预期插队”误当成模型输出合同损坏，再用 contract repair 重问同一
   决策。它同时违反“平台不抢模型策略决定权”和“不要把合法动作伪装成协议失败”两条原则。

本轮修正后的合同：

- 终态 claim 的断路器改用“解析后的义务身份 + class/target/method/parameter”语义指纹，
  evidence refs、报告文字、batch 顺序和 alias 变化都不能重开同一终态。
- 第二次终态重交会进入 cooldown，并记录具体 obligation；cooldown 只阻断仍在集合中的
  终态 batch，不误伤其它真实 ready claim。
- 第一次终态重交会明确告知模型该义务已终态，并同时给出当前 unresolved mechanisms、
  evidence shape 和 candidate tools；R115 的 upload 会在此时重新进入可执行前沿。
- 广度调度不再抛 `coverage_lane_starvation_ignored`。合法证明动作先继续；连续两次没有
  推进广度才做 bounded deferral，canonical coverage debt 保留，冷却后重新出现。旧的
  coverage-contract repair 分支已删除，不再用 contract failure 计数。

本轮离线门：

- `tests/unit`：`4286 passed, 4 skipped`。
- Host/context/coverage/proof/replay 最新代码聚合：`444 passed`。
- Host/Ledger/Scorecard 等扩展聚合：`650 passed`。
- guard：`166 passed`。
- R110 strict replay：14 findings、`invariants_pass=true`、`baseline_failures=[]`。
- Ruff、compileall、`git diff --check` 通过。

R115 的 scorecard、oracle 和 trace 保留为能力与效率失败基线。R115 证明“能发现并正确
绑定 23 条 finding”，但还不能证明 root-cause 修复后的回合数、prompt median、coverage
收敛和 core recall。因此当前仍为 **NO-GO**，下一次只允许启动一次新的 clean acceptance
run。

## R116 clean acceptance、revision 与报告合同修复（2026-11-17）

Engagement：`eng_r116_dvwa_20261117`
Host run：`host_asset_url_bafd3a744caf88caff06_handoff_77d9c142de10bc00`

R116 验证了 R115 两项根因修复已经实际生效：

- Host 自然 `succeeded / finished`，没有 contract-repair-exhausted 或被重新复活的 target review。
- 旧的终态 claim 重交长循环消失；upload 进入真实 proof lane，5 次 durable mutation 全部 `cleanup_status=verified`。
- turns 111→103，model calls 123→115，prompt median 62,678→56,279；大量证据、报告和 cleanup 绑定仍保持 100%。
- Report Writer 最后实际完成；`report_pending=false`，无 pending/blocked writer。

但 R116 scorecard 只有 0.7188，能力结果仍不能接受：

| 指标 | R110 | R115 | R116 | 判定 |
| --- | ---: | ---: | ---: | --- |
| Confirmed findings | 14 | 23 | 14 | R116 回退 |
| Confirmed classes | - | 9 | 8 | R116 回退 |
| Core recall | 100% | 83.33% | 83.33% | 未改善，缺 File Inclusion |
| Extended recall | 50% | 50% | 50% | 未改善 |
| Evidence binding | - | 100% | 100% | 通过 |
| Cache | 82.94% | 85.02% | 84.52% | 仍低于 90% |
| Prompt median | 61,887 | 62,678 | 56,279 | 改善 |
| Host turns / calls | 107 / 120 | 111 / 123 | 103 / 115 | 改善但仍高于成熟目标 |
| Contract failures | 21 | 20 | 11 | 改善但未收口 |
| Duplicate tool ratio | - | 13.7% | 10.6% | 略超目标 |

R116 新暴露并已定位的通用问题：

1. 两个已经纠正为 authenticated-only、移除过度影响的 narrow revision，在提交前被
   `pre_judge_alias_gate` 按 same-surface rephrasing 合并回原 broad obligation。结果 revision
   从未到达 Judge，FI 和 source-viewer traversal 两条已有控制/扰动/readback 的结果被丢失。
2. CSP marker 被反射进 `src=` 后，`/vulnerabilities/csp/MYCSPMARK8` 被当成真实 endpoint，
   产生 H04 fake unvisited debt。占位 token 识别只覆盖 `MARKER`，没有覆盖模型实际使用的
   `MARK...<digits>`。
3. claim repair 的 native `submit_claims` schema 允许单条 claim 的 reason、claim 和 report
   fields 合计远超输出预算，R116 至少 6 次因 tool arguments 截断成为非法 JSON。
4. Report Writer 把“没有判定：已确认 14 条结论”误判成整份报告否认确认结果，导致先在
   pending 后 blocked。该空标签现已规范化为“判定记录”，真实 14 条表格保留并成功重生成报告。
5. proof tail 只有 6 turns，决策阶段结束时仍有 12 debt / 10 blocking debt。Host 允许 truthful
   partial close，但 coverage 指标因此不达标。`H07=5`、`H04=2`，core recall 和 finding
   count 均未达到产品目标。

R116 后的新增合同：

- `revision_required` 或带 `source_obligation_id` 的 obligation 永远绕过 pre-Judge alias gate；
  新 revision 必须获得自己的 Judge verdict，accepted 后才能 supersede broad source。
- accepted/refuted/closed revision 的 `superseded_by` 现在同样关闭 broad source 的 proof debt；
  被取代的宽 claim 保留在 limitation/history，不再让已经接受的窄结论形成 false partial。
- placeholder endpoint 识别覆盖 `MARKER` 与 `MARK<digits>`，反射 payload 不再制造 coverage debt。
- `submit_claims` native schema 对 reason、claim、evidence refs 和 report fields 设置可输出边界；
  避免把“参数被截断”伪装成模型合同失败。
- Report Writer 对 popped judgement label 做语义规范化，而不是丢弃整份有效报告。
- `http_state_change_workflow` 增加机制中立的 `effect_probe`：写入和 post-change readback
  后、回滚前可调用 `browser_verify` 或 `interaction_poll`。探针失败也强制执行回滚；非法
  探针在任何写入前拒绝。嵌套 browser execution 会生成同一事务证据原子中的
  `browser_execution` typed fact，解决 stored XSS 无法在写入存在期间验证的结构缺陷。
- client-execution 的 model-authored negative disposition 现在按 target/parameter 跨
  GET/POST 收口，因为 sink 属于渲染后页面而不是传输方法；通用请求效果仍保留 method 边界。
- PDF、图片、音视频、字体等静态媒体链接只作为 discovery evidence，不再伪造“未访问攻击面”。

这些修复通过 Host/tool/ledger/report/context/coverage/replay 聚合 `591 passed`；全量门为
`4296 passed, 4 skipped`、guard `166 passed`，Ruff、compileall 与 diff check 通过。
R116 oracle、scorecard 和 Host trace 已保留。当前仍为 **NO-GO**：revision 修复尚需在
下一次真实 run 中证明 FI/source-viewer 能进入 finding，同时 H05、H07、H04、cache 和
skill/knowledge attribution 仍未达到成熟目标。

### R116 后二次根因收口（2026-11-17）

本轮不再追 R116 的单点表现，而是清理造成“已有处置仍显示债务”“已确认页面仍待审查”
和“来源工具无法归因”的三类通用语义错误：

| 故障 | 根因 | 修正 |
| --- | --- | --- |
| R116 `view_help.php` 已有 traversal 负向处置，却仍保留 evidence-triage debt | opportunity linker 只读 obligation/hypothesis/surface review，不读 model-owned applicability | applicability 以 target/method/parameter、机制和 evidence-ref/typed-fact alias 对账 opportunity；tool receipt、错误方法/参数/机制或无关证据不能消债 |
| broad hypothesis 已 refuted，镜像 obligation 仍为 not_attempted 并持续形成 proof debt | proof reducer 只读 obligation 自身 status/duplicate/supersede，不读 Judge 对 source hypothesis 的权威终态 | refuted/accepted/closed source hypothesis 关闭其镜像 broad proof；独立 revision 通过 `source_obligation_id` 保留自己的 proof debt |
| 每个成功 visited URL 都被要求 model-authored surface review | `visited_without_surface_review` 仍生成 CoverageDebt，和 `unreviewed_visited_endpoints()` 的既有语义冲突 | endpoint visit 只作为 discovery observation；input、mechanism、显式 blocked review、proof、mutation、triage 仍独立阻断 |
| accepted resource-level finding 仍留下 endpoint review debt | canonical verdict 在空 parameter 时提前返回，未记录 endpoint 终态 | endpoint 与 input 终态拆开：accepted/refuted/closed resource 关闭 endpoint observation，空 parameter 不关闭具体 input |
| 静态媒体和已清理位置进入 review cohort | visited surface 分支未复用 endpoint_visit 的 static/placeholder/cleanup 过滤 | visited 分支不再生成 review debt；显式失败观察仍可形成 blocked debt |
| R116 Skill 已加载但 `source_usage` 无法落账 | `record_state` native schema 没有 `source_usage` 字段，source-only 记录也被 no-progress 判定 | `record_state` 支持有界 source attribution；source_usage 进入 typed progress signature；工作板显示 pending kinds 和 `claim_id=session` 处置方式 |
| settlement 的 surface review 批量被压成 1 条 | list limit 使用不存在的 `surface_reviews` 键，真实键是 `surface_review_records` | 键名统一；剩余真实审查动作保持有界批次，不再一轮只暴露一个 endpoint |
| 同一 model batch 重复相同 GET（R116 单轮最多 4 次） | 跨回合 no-progress breaker 存在，但 action 入口未对 batch 内 fingerprint 去重 | 完全相同 action 只执行一次并记录 suppressed count；不同参数/工具及后续显式刷新保留 |

验证结果：

- R116 历史 Host state 用当前 reducer 重算：8 debt → 4 debt；剩余为 FI/source-viewer
  两条独立 revision proof 和 source-viewer/xss_s 两条 mechanism，均是真实未终态。
- `test_canonical_domain_ledger`、Host context、Host loop、worker、coverage、replay、
  session state、adapters 聚合 `625 passed`。
- 全量 unit 首轮 `4303 passed, 4 skipped`，只暴露两处旧的 visited-surface bookkeeping
  断言；两处合同修正后的完整测试文件 `16 passed`，实现代码未再变化。guard `166 passed`；
  Ruff、compileall、diff check 通过；R110 strict replay 仍为 14 findings 且
  `invariants_pass=true`。

这仍不是“新 run 已验证”。下一轮真实 run 的验收重点因此明确为：FI/source-viewer 的
独立 revision 是否到达 Judge、stored-XSS 是否在 rollback 前完成 browser effect probe、
Skill/Knowledge 是否有真实 source attribution、R116 的 4 条历史真实缺口是否消失，以及
turns/calls/cache/finding count 是否不回退。

### 可复现性与验收身份收口（2026-11-18）

总审计发现，代码测试通过并不等于可以审计一次真实 run：Kali 当时由手工
`python -m netsec_control_plane` 启动，`/health` 的 commit/checkout 为空，运行工作树还有
大量未提交文件。R116 scorecard 也只记录 engagement/report，没有绑定产生该结果的代码与
模型配置。因此新增以下 P0 合同：

- 新增 `netsec.control_plane_build/1`。`/health` 现在返回完整 commit、checkout head、
  process start time、dirty 状态、dirty 文件数、worktree/pending-status 摘要、package
  manifest 摘要和 build source；可通过环境变量冻结，也可从 `NETSEC_PACKAGE_MANIFEST.json`
  恢复包身份。
- Host state 在每次 run/resume 时写入 `budget.runtime_build`，并冻结 primary/judge
  `runtime_model`。Host transition event 同时携带两份 provenance。
- acceptance scorecard 升级到 `netsec.agent_acceptance_scorecard/2`；新增阻断项 A04：
  run-time build 必须存在且干净、provider/model 必须存在、run build 与当前 control-plane
  build 必须一致。历史 R116 scorecard 保持 `/1`，不会被事后改写。
- `start-control-plane.sh` 只接受干净 HEAD，并用完整 SHA 启动；bootstrap 不再提示手工绕过
  启动脚本。`ensure_control_plane.sh` 若发现运行进程 commit 与当前 HEAD 不同，会拒绝把该
  服务报告为可用。
- package verifier 在 `--strict-clean` 下把 dirty source manifest 作为错误，而不是 warning。

本轮定向验证：runtime status、scorecard、deploy assets、worker build capture 和 adapter
事件投影聚合 `657 passed`；全量 unit `4312 passed, 4 skipped`，guard `166 passed`；前端完整
build 通过。实现已提交。用户本地删除的两份 Skill 不进入本轮状态判断：它们由用户系统维护，
远程数据保留；发布使用 `git archive HEAD` 的 exact snapshot，因此不再以本地工作树 dirty
阻塞 package。部署后再从该 exact commit 重启 Kali。

## R117 exact-build DVWA acceptance（2026-11-18）

Engagement：`eng_r117_dvwa_20261118`。运行代码来自 clean package
`netsec-agent-v2-phase-r-v2-b911defaf.zip`，Host state 与 scorecard A04 均绑定：

- commit：`b911defafc1ff8dc25d5ef847be7d5de765fc82c`
- package SHA256：`497da6828004be7157204dc4c973e787269e1f8f336f3a276db1077f1da1b11a`
- provider/model：`deepseek_official/deepseek-flash`
- run-time build `dirty=false`，并与 control-plane build 完全一致。

本轮首要目标“真实 run 是否可复现、可审计”通过。Host 自然 `succeeded / finished`，
Report Writer 完成，最终无活动 task/lease，lifecycle violation 为 0，DVWA upload 目录为空。
scorecard 结果仍为 FAIL：

| 指标 | R116 | R117 | 判定 |
| --- | ---: | ---: | --- |
| Build provenance | 无 | exact clean package | PASS |
| Confirmed findings | 14 | 14 | 未改善 |
| Confirmed classes | 8 | 7 | 回退 |
| Core recall | 83.33% | 83.33% | 未改善 |
| Extended recall | 50% | 33.33% | 回退 |
| Evidence binding | 100% | 100% | PASS |
| Cache | 84.52% | 83.54% | 回退 |
| Prompt median | 56,279 | 60,258 | 回退 |
| Host turns / calls | 103 / 115 | 106 / 124 | 回退 |
| Contract failures | 11 | 12 | 未改善 |
| Duplicate tool ratio | 10.6% | 13.6% | 回退 |
| Host RSS growth | 275 MB | 0 | PASS |
| Score | 0.7188 | 0.7245 | 仍 FAIL |

R117 的正向能力变化：

- File Inclusion 已形成 accepted finding。
- `/hackable/uploads/` directory listing 已形成 accepted finding。
- Host 自然终态、证据绑定、报告与 judgement ledger 一致性都保持。
- Rss 周期维护后无净增长。

仍未达标的业务结果：

- Setup exposure 丢失。
- Stored XSS、brute force、weak session、source-viewer traversal 未命中。
- 最终 canonical reducer 仍保留 26 条 blocking debt：proof 9、mechanism 8、surface review 4、
  mutation 3、endpoint 1、evidence triage 1。

R117 暴露的通用根因：

1. placeholder filter 对大小写敏感；`/vulnerabilities/csp/r117cspmarker` 再次成为伪 endpoint。
2. `http_state_change_workflow` 的 `assert_status` 数组在 snapshot 阶段被 `int(list)` 抛错；
   effect probe 的 cookie jar 路径错误也未在执行前被 schema/参数合同阻断，造成多个 mutation
   失败并在终态留下未恢复债务。
3. Source attribution 仍不可用：模型给出 loaded skill 名称 `wstg-info-05`，normalizer 只接受
   `skill:wstg-info-05` 形式，将其视为 unknown source，最终仍由 platform 记录 unattributed。
4. Proof/settlement 顺序仍导致 target tools 先冻结、随后 Judge 才要求新证据；turn 103 后
   只能 partial finish。
5. 96K transcript watermark 在 turn 26、68、103 触发前缀重写；离线 replay 显示 3 次
   prefix break 浪费约 811K chars，append-only 预测 cache 为 95.83%，实际 83.5%。
6. Surface/input coverage 仍偏晚：H03=5 个未判读输入，H07=10 个风险相关未决，说明探索和
   proof 收敛仍落后于模型调用预算。

验收工件：

- `docs/history/runs/r117-acceptance-scorecard.json`
- `docs/history/runs/r117-acceptance-scorecard.md`
- `docs/history/runs/r117-dvwa-oracle.json`
- `docs/history/runs/r117-host-contract-trace.json.gz`

当前结论仍为 **NO-GO**。不能把“Host 成功结束”解释为“Agent 能力达标”；下一次 run 之前
必须先修复上述通用合同，尤其是 placeholder、state-change schema、source attribution、
proof-freeze timing 和 cache prefix 五类问题。

## R117 七项通用合同收口（2026-11-18，未起新 run）

本轮不把“某个 DVWA 样本不再报错”当作完成。七项分别落到共享合同、执行前校验、事件事实和
状态机终止条件上，并用 fail-first/回归测试锁定：

| # | 问题 | 收口实现 | 合同验收 |
| --- | --- | --- | --- |
| 1 | reflected marker 伪 endpoint | 新增共享 `surface_identity`；discovery、Host reducer、canonical ledger 不再各写一套正则。数字型 marker 大小写不敏感，`/marker` 等真实小写路由保留 | surface/discovery/ledger 合同通过 |
| 2 | `assert_status` 数组崩溃 | workflow 在 snapshot 与 mutation 之前把标量、数字字符串、状态列表统一为有界 HTTP 状态集合；非法值返回 `invalid_arguments`，`mutation_executed=false` | int/string/list/非法值及 workflow 集成测试通过 |
| 3 | effect probe/cookie jar 后置失败 | cookie-jar 信任边界提取为共享 path contract；effect probe 和所有事务阶段都在第一笔写请求之前预检，非法路径不会创建 mutation debt | 预检失败时 client calls=0 |
| 4 | 已观测 Skill 名称被判 unknown | Host state 持久化本轮成功 skill search/load 观察到的名称；只有事件观察过的裸名称才能归因为 `skill:<name>`，虚构名称仍拒绝，unload/上下文裁剪不抹除历史归因 | search-result 持久化与 loaded projection 为空后的归因测试通过 |
| 5 | Judge 在 tools frozen 后才请求证据 | 新增一次全局、具体缺口触发的 Judge evidence tail：必须有 `missing/required_evidence/repair_actions`，最多 4 turns/16 calls；同一缺口第二次不重开，无具体缺口的 `needs_evidence` 不重开 | 一次重开可接受、重复缺口诚实 partial、vague gap 不重开 |
| 6 | 96K transcript 水位反复改写缓存前缀 | transcript 恢复为 append-only 主日志；900K provider profile 使用约316.8K runway，320K 封顶。动态 prompt 体积由 typed workboard 控制，不再靠改历史日志压低 | 水位派生、R117 strict replay、cache-prefix 合同通过 |
| 7 | input/mechanism breadth 收敛过晚 | unreviewed input 按 endpoint+method 批量形成一个 page review 作业；整批 applicability 或一个有证据的 surface review 可推进。第二次 bounded deferral 后进入一次 typed hard gate，模型必须判读或给出带证据的 blocked/not-applicable，不能无限延后 | 批量身份、整批推进和 hard-gate 测试通过 |

本轮定向回归：

- Host target loop：`349 passed`。
- state-change/tool depth：`39 passed`。
- surface discovery + canonical ledger + Host worker：`123 passed`。
- Host context/session/source attribution：`123 passed`。
- report maturity/probe contracts：`38 passed`。
- report-evidence/host-replay/cache/contract correction：`28 passed`。
- guard：`2 passed`；Ruff、compileall、`git diff --check` 通过。
- R117 strict host replay：`invariants_pass=true`、`violations=[]`、`baseline_failures=[]`。

### 为什么这些问题会反复出现

根因不是“少写了一个分支”，而是同一个语义在多个层次各自实现、且校验时机比状态变更晚：

1. 同一身份规则分别存在于 discovery、Host 和 ledger，单点更新必然留下漂移。
2. 工具 schema 接受的值与执行器内部假设不一致，错误直到 snapshot/执行阶段才暴露。
3. 参数合法性校验位于 mutation 计划之后，失败已经是可见的 partial execution。
4. 来源归因从“当前最终内存”反推，而不是从本轮已发生事实读取；裁剪或 unload 会破坏历史。
5. settlement 冻结是终态动作，但独立 Judge 的结论尚未产生；冻结边界早于验证边界。
6. 缓存由“压缩 transcript”降成本，而压缩会改写 provider 前缀，直接摧毁缓存收益。
7. 广度与 proof 共用轮询/冷却计数，没有独立生命周期和最终升级条件，导致债务永久留守。

这次修复的原则因此是：共享身份、执行前校验、事件事实归因、Judge 触发的一次性重开、
append-only 历史、typed workboard，以及 breadth 的硬终态升级；没有再按 DVWA 类别添加特判。

### 仍未假装解决的事项

- R117 的历史3条 mutation debt 不能由新代码自动洗白。上传目录为空是外部事实，但历史工具事务
  没有留下足以归因到每个 mutation 的恢复证明；新 preflight 只能阻止未来同类非法参数 debt。
- R117 剩余26条 canonical debt 是报告 partial 的诚实原因，不是单独的报告投影 bug。当前 API
  报告实际有189项 evidence number map，vulnerability finding 的 `evidence_ids` 非空，未复现
  “导出 evidence refs 全空”的怀疑。
- 6次无效参数、12次 contract repair、13.6% duplicate tool ratio 和 35.7% failure recovery
  仍需新 run 观察残差；本轮只消除了已确认的 status-list、cookie-path 和 source-name 根因。
- H03/H07/H04/H05/H06 的真实改善、目标轮数和缓存提升必须由下一次单一 clean run 验证；离线
  合同通过不等于漏洞发现能力已经达标。

因此当前状态是：**七项 R117 通用合同已实现并完成定向验收；能力门仍为 NO-GO，下一轮真实
run 仍需单独授权。**

## R118 clean acceptance（2026-11-18）

Engagement：`eng_r118_dvwa_20261118`；Host run：
`host_asset_url_bafd3a744caf88caff06_handoff_ba7f95126f5b313d`。运行代码为最终 release
commit `ed769e329488137a7d531b9b14e0d11534701ab4`，service 与 Host state 的 build identity
一致且 `dirty=false`。Host 自然 `succeeded / finished`，Report Writer 完成，终态无 active
task/lease、无 ready task；DVWA upload 目录最终为空。

| 指标 | R117 | R118 | 判定 |
| --- | ---: | ---: | --- |
| Score | 0.7245 | **0.7941** | 改善，仍 FAIL |
| Confirmed / classes | 14 / 7 | 12 / 6 | 回退 |
| Core recall | 83.33% | 66.67% | 回退 |
| Extended recall | 33.33% | 33.33% | 持平 |
| Evidence binding | 100% | 100% | PASS |
| Duplicate confirmed | 0 | 0 | PASS |
| Cache | 83.54% | **90.52%** | PASS |
| Transcript compaction | 2 | **0** | PASS |
| Prompt median | 60,258 | 109,830 | 回退 |
| Host turns / calls | 106 / 124 | **97 / 106** | 改善但仍超标 |
| Contract repair | 12 | 13 | 未改善 |
| Invalid arguments | 6 | 9 | 回退 |
| Duplicate tool ratio | 13.6% | **8.9%** | PASS |
| RSS growth | 0 | 10.8 MB | PASS |

R118 accepted findings 覆盖 command injection、SQLi、blind SQLi、reflected XSS、file upload、
weak session，以及 config/hackable 目录与配置源码泄露。相较 R117 新确认了 weak session、
config directory/source exposure 和 username enumeration；H03 未判读 input、H04 未访问
endpoint、D03 未测试 hypothesis 均降为 0，Skill attribution 也达到目标。

外部 oracle 仍缺失 File Inclusion、setup exposure、stored XSS、CSRF password change、brute
force 和 source-viewer traversal。最终 14 条 blocking debt：mechanism 8、proof 6，主要围绕
xss_s stored/client execution、CSRF 和 upload state-change 的重复语义，以及 FI/setup/
config backup/hackable flags 的 proof 未闭合。

### 两处关键“看到了但没有变成 finding”

1. File Inclusion：typed differential 已包含 `page=/etc/passwd` readback，核心原语实际存在。
   但模型把 claim 扩写成 “Unauthenticated-equivalent”、未执行的 remote scheme 和 config
   readback 证明，并写了与证据不一致的相对 traversal 结果。Judge 因这些未证明外延拒绝；
   narrow revision 又继续要求 scheme/config 证据，而没有退到一个只声明绝对路径 readback 的
   最小可证命题。
2. Setup exposure：Stage 1 已明确观察到 `/setup.php` 无需认证返回 200，Host 也获得匿名与
   认证响应；但 typed `http_response` fact 只保存 target/status/evidence ref，没有保存
   `auth_mode=anonymous`、Cookie 是否存在和请求 header/context。Judge 无法区分两次响应的
   认证边界，因此把该 exposure 以 `not_attempted` 保留为 proof debt。

这两个掉点说明最后一段仍是系统主瓶颈：模型会写超出证据的 prose，平台又没有足够 typed request
provenance 来支持最小真命题；Judge 拒绝是正确行为，问题在上游 claim/proof 合同。

### R118 新暴露的通用问题

- Prompt median 因 append-only 320K runway 升到 109.8K；cache 虽提升到 90.5%，但上下文工作集
  过大。下一步需要稳定的 typed-fact 增量视图或固定摘要块，不能重新回到反复改写 transcript。
- Knowledge 检索没有进入最终 claim attribution（E03=0），而 Skill attribution 已正常。
- 13 次 contract repair 集中在 applicability 字段名/空 name、空 claim、hypothesis 缺字段、
  非 JSON 输出和过长 claim 截断；已有修复有效，但基础 schema 学习成本仍偏高。
- 9 次 invalid arguments、工具失败后修复率 26.3% 仍偏高。
- `xss_s` 同时产生 client_execution、xss、xss_stored 多个 mechanism debt，说明 applicability
  与 canonical mechanism 的语义归并仍不足；not reviewed 并不等于一定要多次重复同一 sink。
- H07 unresolved=11；虽然 H03/H04 已清零，但模型保留的风险相关 mechanism 没能在 settlement
  前全部获得 verdict 或证据化 narrowing。

验收工件：

- `docs/history/runs/r118-acceptance-scorecard.json`
- `docs/history/runs/r118-acceptance-scorecard.md`
- `docs/history/runs/r118-dvwa-oracle.json`
- `docs/history/runs/r118-host-contract-trace.json.gz`

当前结论仍为 **NO-GO**。R118 证明运行、缓存、去重和部分覆盖修复有效，但还不能稳定把已有强证据
转化为最小、可证、可接受的 finding，也没有达到目标 recall/finding 数或上下文效率。下一轮 run
之前应先修复上述 claim narrowing、typed auth provenance、mechanism dedupe、knowledge
attribution 和 prompt work-set 五类根因。

### R118 后通用合同修复（未起新 run）

- typed HTTP/differential facts 现在记录 `auth_mode`、`cookie_present`、
  `session_attached` 与 `auth_basis`，只记录认证边界，不保存 Cookie/token 值。Judge
  catalog 同步携带这些字段；claim schema 增加可选 `auth_scope`。
- Judge `needs_evidence` 的修复指令明确区分“补缺失事实”和“删除未证明外延”：模型可以移除
  auth scope、scheme、impact 或 sibling-file 断言，不必为了满足 missing 列表继续扩写。
- `xss`、`xss_stored`、`client_execution` 在同一 endpoint/method 下收敛为一个
  `client_script_execution` debt family，并在 metadata 保留全部原 mechanism classes 和 units。
  用 R118 终态重算 canonical debt，从 14 条降到 12 条。
- resource-level applicability（CSRF/state-change 等）在缺 location/name 时自动使用稳定
  `location=resource` 和 class 作为 subject，不再要求模型伪造输入字段。
- source usage 的 `none/null/no_source/not_applicable` 哨兵现在表示显式
  `model_declared_no_source`，不再被归入 invented source kind。
- Host transcript 水位曾从 320K 调整到 900K profile 下约 126.7K，cap 128K。R119 实测
  出现 2 次 compaction，cache 从 R118 的 90.52% 降到 80.8%，说明该离线模拟不可靠；现已
  回退到实测 cache-safe 的 316.8K/40% runway。

本轮受影响回归：Host loop/worker/context `496 passed`；ledger/source/capability/report/replay/
contract 聚合 `121 passed`；Ruff、compileall、`git diff --check` 通过。未启动真实 run。

## R119 clean acceptance（2026-11-19）

- Engagement：`eng_r119_dvwa_20261119`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_59d8f45b8823b71a`
- Build：`faaac93a7bbc89d934a68d408d9efb51a525c7c7`
- Score：`0.7653`，FAIL
- Host：`succeeded / finished`，Report Writer 完成，终态无 active task/lease
- confirmed findings：13，duplicate 0，evidence binding 100%
- DVWA oracle：core recall `83.33%`，extended recall `16.67%`
- cache `80.8%`，compaction 2，prompt median `51,879`
- Host turns/calls `134/152`，contract repairs `27`，invalid arguments `11`
- Canonical debt `24`

R119 的正面变化：

- FI、setup exposure、stored XSS、DOM XSS 和 source-viewer reflected XSS 均进入 accepted finding。
- setup/FI 从 R118 的“有证据但无法提升”变成真实 accepted，auth provenance 与最小 claim 方向有效。
- endpoint coverage 93.75%，H03/H04 为 0。

R119 的明确回退：

- file upload、weak-session 从 R118 的 accepted 变成缺失。
- contract repair 从 13 升至 27，invalid arguments 从 9 升至 11。
- 128K transcript 水位实际触发 2 次 compaction，cache 从 90.5% 回落到 80.8%；prompt median 虽降到 51.9K，但缓存代价过高，现已回退到 316.8K。
- coverage completion tail 实际开启，但 12 个追加回合没有降低 debt，最终仍以 contract-repair partial finish 结束。
- strict replay 失败：`terminal_obligation_resurrected` 1 次（turn 72）。turn 85 是逐字段相同的重复 snapshot；turn 134 是同一 turn 内的单调终态推进，原 replay 把它们都误判为 order regression。新 replay 对相同 snapshot 幂等去重、允许同 turn 单调推进，但仍拒绝 turn 倒退和终态复活。

结论：R119 证明 auth provenance 和 claim narrowing 的价值，但没有达到 success，且 completion tail、上下文水位和终态不变量都出现新问题。当前禁止进入真实 benchmark。R119 后的离线修复已经撤销 completion tail、恢复 cache-safe 水位、阻止 claim revision 终态复活、修正事件幂等与 replay 同 turn 语义，并修复共享 artifact 跨机制消费和 upload readback 目标绑定；仍必须由合同回归和下一次 clean run 验证，不能直接宣称能力恢复。

R119 后的第二轮收口进一步把幂等推进到持久化 store 边界，新增确定性 Host event ID、memory/SQL 重复事件吸收与冲突拒绝；将 evidence/binding/coverage 缺口从模型合同失败指标中分离；并增加基于 registry 唯一 JSON Schema 的工具参数规范化与执行前校验。至此 R119 暴露的代码/设计不变量均已形成回归测试，剩余指标必须在一次 clean run 中验证。

验收工件：

- `docs/history/runs/r119-acceptance-scorecard.json`
- `docs/history/runs/r119-acceptance-scorecard.md`
- `docs/history/runs/r119-dvwa-oracle.json`
- `docs/history/runs/r119-host-contract-trace.json.gz`

## R120 clean acceptance 与 proof-efficiency 收口（2026-11-19）

- Engagement：`eng_r120_dvwa_20261119`
- Host run：`host_asset_url_bafd3a744caf88caff06_handoff_6ad91c1a9215a429`
- Build：`158b69cfc5808acbd9ac055f966cb991f639e06b`
- Score：`0.7234`，FAIL
- Host 与 Report Writer 均进入终态，无 active task/lease；Host 状态为 `budget_exhausted`，原因 `settlement_coverage_incomplete`
- confirmed findings：16，duplicate 0，evidence binding 100%
- DVWA oracle：core recall `83.33%`，extended recall `66.67%`
- cache `90.79%`，compaction 0，prompt median `110,076`
- Host turns/calls `121/135`，contract failures 8，workflow corrections 10，invalid arguments 14，duplicate tool ratio 18.57%
- strict replay：`invariants_pass=true`，无终态复活、重复 turn、证据或 Judge 账本违规

正面结果：上传与弱会话重新稳定进入 accepted；明确覆盖 8 个类别；Judge/ledger/report 证据一致；cache 达到门槛；工具、浏览器、SQL、状态事务均真实执行。业务缺口是 setup exposure、brute force、source-viewer traversal 未命中，另有 3 个输入未获得 applicability disposition。

根因与收口（`9edf1c8a9`）：

- proof tail 曾允许第二段扩展，R120 在最后一个 accepted finding 后继续消耗 11 个回合但 recall 未提升；现在只允许一次有界 proof tail，不再续段。
- evidence opportunity 过去只接受创建时保存的 exact evidence refs，导致同一 target 上后来产生的更强证据反复得到 `claim_evidence_opportunity_mismatch`；现在新证据只要满足该 class 的 proof lane 即可升级 opportunity，lane 不足时返回精确 evidence-gap。
- browser `expect` 过去把 `document.scripts.length > 0` 这类结构性真值当作 payload execution；现在必须有至少 5 字符的具体 quoted marker，或由 target action 触发 dialog/page error。
- raw mutating curl/browser 调用过去被统计为 `invalid_arguments`；现在语义明确的 mutation-policy 拒绝标记为 `blocked`，schema 错误仍为 `invalid_arguments`。
- `curl_http_probe` 因工具整体可 POST 而失去所有 GET/HEAD 复用；现在按 call method 判断 state-neutral，因此相同 GET 可复用 exact receipt。
- settlement 过去冻结 `record_state`，使 3 个已观察输入无法在收尾阶段 disposition；现在允许只针对未 model-reviewed 单元的 applicability/surface review 记账，禁止新增 hypothesis/input/relation/flow/source facts，也禁止改写既有模型判断。
- Judge 明确 exposure-scoped evidence 的边界：anonymous/credentialed reachability 或 readback 足以证明 exposure 本身，不得要求未声明的 reset/write action；cookie 属性证据只支持属性范围内的 claim。

验收工件：

- `docs/history/runs/r120-acceptance-scorecard.json`
- `docs/history/runs/r120-acceptance-scorecard.md`
- `docs/history/runs/r120-dvwa-oracle.json`
- `docs/history/runs/r120-host-contract-trace.json.gz`
- `docs/history/runs/r120-run-acceptance.txt`
- `docs/history/runs/r120-contract-replay.json`

## R124 -> R128 能力回退根因收口（2026-11-20，未起新 run）

R124 曾达到 20 findings / 9 classes；R128 回退到 13 findings / 9 classes。逐项对照后，7 条
结果差不是统一的能力退化，而是三个 state/evidence 链路和一个 proof 计划缺口：

| 回退项 | R128 真实原因 | 当前通用修复 |
| --- | --- | --- |
| DOM XSS 丢失 | Judge 已指出两条 browser 证据记录了真实 `alert`，但模型将更强 claim 投回原 terminal obligation；平台只记录 `terminal_claim_resubmission_ignored`，没有创建新 revision | terminal obligation 保持不可变；同表面/类别的新 claim 自动进入新的 `claim-revision`，当前证据直接路由到 Judge，不再回填旧终态 |
| stored XSS 丢失 | 模型没有形成 baseline/write/browser/cleanup/absence 的完整 proof plan，因缺少可验证清理路径而主动 withhold | XSS ProofPlan 区分 reflected/DOM 与 stored；stored 必须按 baseline、durable write、browser execution、cleanup、post-cleanup absence 推进 |
| upload directory listing 丢失 | transaction 外层 POST 与 nested baseline GET 共用一个 artifact；目录列表证据被绑定到上传表单，没有绑定到 `/hackable/uploads/` | surface discovery 和 typed evidence 按 transaction phase 自己的 URL/method 解析；nested autoindex/setup/source response 只归属实际 nested request |
| `/hackable`/uploads/users/flags 曝光漏报 | 单字符 payload 路径、traversal 选择器和错误相对拼接被提升为 endpoint debt，挤占并污染真实目录发现 | canonical endpoint 只拒绝结构上无效路径；请求值形成的直接子路径按来源 URL/query provenance 判定为 reflection；合法短路由仍保留 |
| applicability 未闭合 mechanism debt | R128 的部分 resource-level narrowing 只有 reason、没有 `basis`；另有 `query:ip` 与 canonical `query` identity 不一致 | applicability 统一 canonical location identity；带类别/narrowing 的判断必须有 evidence basis 与 reason；空 basis 永不自动消债 |
| `effective_turn_limit` / budget exhausted | 实际结算上限为 `proof_handoff + settlement_turns`，投影仍显示 proof handoff；最后窗口没有可用 claim-ready 项时仍被标为 runtime budget failure | 修正 effective limit；无 claim-ready 项、target 可达且只剩诚实 partial debt 时以 `truthful_partial_finish` 结束，不再伪装 runtime budget exhaust |
| terminal surface review 无法批量收口 | 同 endpoint/method 的多个输入必须逐项遗留 surface review | 有精确 evidence alias 的 terminal surface review 可批量覆盖同 transport 输入；不同 method/endpoint 仍不能互相洗白 |

### R128 离线重算结果

使用 R128 完整 Host state 和当前 reducer，不调用模型、不修改远端状态：

- confirmed findings 保持 `13`，没有因消债牺牲已接受结果。
- canonical debt 从运行时 `20` 收敛为 `14`：mechanism `10`、evidence triage `2`、
  surface review `2`。
- endpoint visit debt 为 `0`；`/etc/passwd`、重复 route root 和 reflected `/x` 均不再进入
  coverage frontier。
- 剩余 10 条 mechanism debt 来自 R128 旧 state 中只有 reason、没有 `basis` 的 narrowing。
  当前 reducer 不会为了让数字变好而把自然语言当证据；新合同会在写入阶段拒绝该类记录。
- 真实 R128 DOM 终态重放已生成新的 `ready_for_claim` revision，原 refuted obligation 保持
  immutable，证明新证据不再被 terminal resubmission 吞掉。

### 回归验证

- Host target loop：`377 passed`。
- context/worker/session/projection：`186 passed`。
- canonical ledger/surface/proof/replay/judgement/scorecard/report：`159 passed`。
- Ruff、compileall、`git diff --check`：通过。
- 相关合计：`722 passed`。
- Kali 前置包 `4449afd53` 的 manifest/SBOM/shell 入口验证通过，远端相关测试 `682 passed`
  （包解压后补建空 `.tmp/`，不属于代码失败）。
- 最终包 `3dedb7cab` 收口“POST 反射 XSS 不等于 stored XSS”以及“相对 route root 去重只
  依赖来源页面、不全局误杀合法重复路径”；manifest/SBOM/shell 入口验证通过，受影响
  Host/ledger/surface/proof 远端回归 `471 passed`。

当前仍为 **NO-GO for benchmark**。本轮解决的是已确认的回退与状态合同；下一次 clean run
必须同时验证结果数不低于 R124 的能力下限、findings 不回退、debt 只含真实未测项、Host
自然 `finished`，以及 prompt/cache/turn 指标没有再次恶化。

## R133 clean run 验收（2026-11-20）

- Engagement：`eng_r133_dvwa_20261120`
- Host run：`host_asset_url_798054e338c75cb22395_handoff_2fbb50dc3db553c9`
- Build：`3dedb7cab9dc`
- Host：`succeeded / finished`，exit code `0`，没有 `budget_exhausted`
- accepted obligation：15（14 confirmed finding + 1 target review）
- duplicate finding：0；evidence binding：100%；surface misclassification：0
- Oracle：core recall `5/6 = 83.33%`，extended recall `4/6 = 66.67%`
- Host turns / calls / tools：`106 / 121 / 156`
- cache：`91.11%`；compaction：0；prompt median：`102,065`
- RSS：final `759,844,864`，peak `838,131,712`，无净增长
- Report：只有 deterministic live summary；mature Report Writer 未完成

### 已恢复的能力

- SQLi 与 blind SQLi、LFI、命令注入、setup 未授权暴露。
- reflected XSS、DOM XSS、stored XSS。
- weak session、brute-force/default credential。
- `/hackable`、uploads、users、flags 的 autoindex/目录元数据曝光。
- 上传工作流真实执行并完成清理，但 file-upload finding 没有通过 Judge。

DOM 和 stored XSS 都进入 accepted，说明 R128 的 terminal revision 和 XSS proof-plan 回退已在
真实执行链中恢复；目录列表也补回了 R128 缺失的多条结果。

### R133 失败与根因

1. **file_upload 没有形成 confirmed finding**：首次 claim 把上传扩大了任意命令执行；
   Judge 正确拒绝。缩窄后的 revision 又要求真实打开 artifact，最终得到
   `artifact_not_read`。上传、读回和清理证据存在，但 Agent 没有在 claim 前完成 artifact
   审查并形成最小、证据完全匹配的 claim。
2. **CSRF 未证明**：已发现 `/vulnerabilities/csrf` 的 GET password 输入，但没有完成
   baseline/change/readback/rollback 事务，也没有 claim。
3. **source-viewer traversal 仍是 debt**：有 selector differential，但没有文件字节回读；
   保持未证明是正确的，不能用“路径回显”伪造 traversal。
4. **输入与风险 disposition 仍不足**：H03 为 6 个未判读 input，H07 为 46.7%，主要集中
   upload、captcha、CSRF 和 JavaScript/CSP 剩余机制。
5. **Stage 1 source attribution**：首次 `skill_search` 缺少 source attribution，Agent 在
   3 次有界修复内自行恢复，没有导致 Handoff 失败。
6. **Report Writer**：第一次分段生成遇到模型返回“合法 JSON 后附额外数据”，旧解析器以
   `Extra data` 丢弃整段；随后重试又遇到 DeepSeek `Insufficient Balance`。因此只保留了
   deterministic live summary，不能计为报告链成功。

### R133 后立即修复

- report component JSON 现在使用 `JSONDecoder.raw_decode` 接受第一个完整对象，附带的额外
  文本不再丢弃整段；正文和事实校验仍由原 validator 执行。
- 目录 finding 的 URL 候选排除反斜杠转义，避免 `/hackable/users/\n2` 污染 canonical target。
- strict replay 使用 finding `verdict_id` 识别 resource-retargeted finding，不再把
  upload→uploads 或 user metadata→users 的正确重定向报成假 violation。
- no-slash module URL 产生的 `/vulnerabilities/vulnerabilities/*` 菜单拼接由来源页面上下文
  识别，不再进入 endpoint debt；合法重复 route 仍保留。

修复后 R133 离线重算：findings 保持 14，canonical debt `23 -> 22`，endpoint debt `1 -> 0`。
strict replay 从 2 个假 violation 变为 `violations=[] / invariants_pass=true`。相关回归
`102 passed`。这些是 post-run 修复，不计入 R133 原始执行 build。

R133 结论仍为 **FAIL / NO-GO**：扫描能力明显恢复，但没有达到完整核心覆盖，upload 和 CSRF
仍缺失，报告链因外部余额与首个解析缺陷未完成。禁止把一次 success Host terminal 或 14 条
结果包装成最终 GO。

## R133 后四层收敛实现（未起新 run）

按“统一状态 → Proof Packet → Coverage/Context → Report/Replay”的顺序完成了第一轮架构收敛。

### 1. Proof Packet 与 Claim Compiler

- evidence opportunity 的 proof plan 现在附带 `claim_projections`，列出 exact evidence refs、
  artifact URI、是否已读取、是否能提交 claim。
- finding/observation claim 在进入 Judge 前必须通过 artifact-read gate；未读证据返回
  `claim_evidence_artifact_not_read`，不再等 Judge 才降级。
- file-upload 只有写入/读回证据时，提前拒绝 `RCE`、任意命令执行、`www-data`、任意文件读取等
  超出证据范围的 claim。
- R133 真实 upload opportunity 离线重算后为 `can_submit_claim=false /
  read_claim_evidence_artifact`，证明该门会截住原始失败路径。

### 2. Coverage Compiler

- 从观测语义产生的 CSRF/upload 等 state-changing debt 现在进入 `mandatory_closure_surfaces`。
- 最后 25% proof 窗口内，无关 target action 会被 `closure_priority_required` 阻断一次，要求
  先推进 state-transaction proof 或提交带证据的终态 disposition。
- artifact read、tool discovery 和 claim repair 被明确豁免，不会被当作“逃逸覆盖”。
- 仍然保留模型定义未知机制的自由；平台只保证已识别的 state-changing debt 不会被饿死。

### 3. Context 与 Memory 工作集

- R133 transcript 后期膨胀到约 65 万字符，而 typed workboard 仅约 2.6 万字符。
- 曾尝试把 900K profile 的 transcript ceiling 降到 95,040、1M 降到 105,600，但该方向与
  R117/R119 的实测回归冲突，已撤回。当前仍是 316.8K / 320K cache-safe watermark，压缩
  目标比例恢复 25%。
- prompt 体积只能通过 typed workboard、ProofPacket、事实摘要和证据指针降低，不能再通过
  高频改历史 transcript 换表面数字。
- `tests/guard/test_large_context_working_set_is_not_collapsed.py` 将 900K profile 不得低于
  316.8K watermark、压缩比例不得超过 25% 固化为独立发布 guard；R133 后的 95K/105K 尝试已撤销。
- 根目录 `AGENTS.md` 将“不变量优先于本轮指标、不得改测试迎合错误实现、不得用压缩历史降
  prompt、live run 不得充当集成调试器”固化为跨会话规则。
- 最终策略修复提交：`060cd3804`；Kali 候选包：`r137/060cd3804`；远端 cache/lab-shape/
  worker/ledger 回归 `130 passed`，lab-shape `FAIL=0`。
- 当前 Proof Packet、artifact requirements、coverage frontier 和强制 closure surfaces 继续
  由 durable workboard 提供，不依赖历史 transcript。

### 4. Report 与 Regression Gates

- Report component JSON 接受第一个完整对象，附带的额外文本不再丢弃整段。
- 模型正文失败时使用 `_markdown_report` 生成完整确定性 results/audit fallback，并在事件中
  显式写入 `results_narrative_source` / `audit_narrative_source=deterministic_fallback`。
- 只有 deterministic fallback 也无法生成时才保持 deferred。
- 新增 `scripts/acceptance_oracle_regression.py`：历史 hit capability 缺失、finding 数下降、
  core/extended recall 下降、evidence binding 下降或重复上升都会失败。
- R124→R133 oracle regression 已能稳定识别 file-upload、CSRF、20→14、core 和 extended
  recall 回退。
- R133 golden trace 已固化为测试，strict replay 要求 `violations=[]`、14 findings。

本轮聚合回归：Host/context/proof `476 passed`，worker/report/replay/oracle `99 passed`，
ledger/surface/coverage `101 passed`；合计 `676 passed`。Ruff、compileall 和
`git diff --check` 通过。

- 代码提交：`9b568222d`
- 计划/验收提交：`257b8f55e`
- Kali 候选包：`/home/kali/netsec-releases/r135/257b8f55e`
- 远端 package 验证通过，受影响 7 个套件 `566 passed`

这完成了架构层的首轮收敛，但仍必须用一次新的 clean run 验证：artifact gate 是否被 Agent
实际执行、CSRF 是否在 closure gate 前进入事务证明、transcript compaction 后 cache 是否保持、
deterministic fallback report 是否成功持久化，以及 capability oracle 是否不再下降。

当前结论仍为 **NO-GO**，但状态机不变量已经稳定。下一步必须把该提交按 exact package 同步到 Kali，完成 package verifier、受影响回归和单次 R121 clean run；R121 重点验收 proof tail 回合数、重复读、invalid arguments、setup exposure、3 个 disposition 和自然终态。

## R134 clean run 验收（2026-11-20）

- 结果：**FAIL / NO-GO for benchmark**。完整记录见 docs/history/runs/r134-run-acceptance.txt。
- Engagement：`eng_r134_dvwa_20261120`；Host run：
  `host_asset_url_798054e338c75cb22395_handoff_2e6bc51b8c2ed003`；执行 build：
  `060cd3804d21`。
- Host 生命周期为 `succeeded / finished`，turn 102，使用 96-turn proof 窗口和
  8-turn settlement 尾段；没有落入 `budget_exhausted`。
- 结果：11 accepted verdict、10 confirmed finding、8 classes、0 duplicate；核心
  recall `6/6`，extended recall `3/6`，证据绑定 `100%`，endpoint coverage `94.3%`。
- 已恢复 upload、CSRF、setup 未认证暴露、stored XSS、blind SQLi 和 command
  injection；R133 的核心缺口已消失。
- Oracle regression 仍失败：R124 为 20 findings / 9 classes / extended `5/6`；
  R134 为 10 findings / 8 classes / extended `3/6`。缺失能力是 brute force 和
  upload-directory listing；total finding 仍从 20 回退到 10。
- 成本：cache overall `91.19%`，Host `92.57%`，Judge `44.51%`；prompt median
  `92,396`，Host turn/call 为 `102/109`，仍高于成熟目标。
- 上下文根因：turn 95 的 Host prompt 为 632,285 chars，其中 stable prefix 7,198、
  动态 context 15,170，而 transcript 为 608,871 chars / 307 messages。仍是以
  历史 transcript 为主，而不是稳定事实板、proof packet 和 evidence pointer。
- closure priority gate 在 turn 77/85/86/91 连续四次拒绝 `execute_tools` 且没有
  产生任何工具动作，造成 dispatching deadlock。
- turn 65 的 `hydra_wordlist_brute` 把带端口和路径的已授权 URL 误判为 scope 外
  （allowed scope 仅为 `127.0.0.1`），导致 brute force 无证明。
- 合同恢复仍有 11 次失败；已记录 `claim_lane_evidence_missing`、
  `surface_review_terminal_cannot_be_reopened` 和
  `applicability_record_invalid_name`。终端 surface 重复写入和资源级 disposition
  的 name 校验会导致整批 `record_state` 失败并遗留 debt。
- 已访问上传文件的精确路径，却没有从路径语义生成父目录 `/hackable/uploads/`
  并探测；`view_help.php`、`view_source.php` 和 brute 的强证据仍停留在
  `evidence_triage`。
- 运行后回滚缺陷：`zxs_probe_9143.php` 在 Host finished 后仍残留于 DVWA 的
  `/var/www/html/hackable/uploads/`。已记录并手工删除，当前目录为空。
- Report Writer 已完成完整 results 报告，但仍是 draft / truthful partial，对应
  scorecard A01 fail、I03 warn。
- 验收产物：`docs/history/runs/r134-run-acceptance.txt`、`docs/history/runs/r134-acceptance-scorecard.*`、
  `docs/history/runs/r134-dvwa-oracle.json`、`docs/history/runs/r134-oracle-regression-vs-r124.json`、
  `docs/history/runs/r134-oracle-regression-vs-r133.json`、`docs/history/runs/r134-contract-replay.json`、
  `docs/history/runs/r134-host-contract-trace.json.gz`、`docs/history/runs/r134-cache-prefix-replay.json`、
  `docs/history/runs/r134-run-report.md`。

下一步不得直接再起 live run。必须先修复 scope canonicalization、closure gate
单次阻断后的显式可执行路由、disposition/contract normalization、上传后目录
sibling 推导、高风险 evidence 自动候选提升、settlement 前清理验证，以及把
transcript 工作集替换为稳定事实板与证据指针。完成后先跑离线 trace 和 oracle
regression，再决定是否允许 R135。

## R134 后根因收口（2026-11-21，未起新 run）

这轮没有继续做 DVWA 特判，而是把 R134 暴露的 9 类机制收敛为通用合同：

1. **Scope canonicalization**：`host:port/path` 目标按完整 authority + path 解析；
   已授权 `127.0.0.1:9100/vulnerabilities/brute/` 不再被误判为 scope 外，错误端口仍阻断。
2. **Upload sibling derivation**：目标确认上传文件可读后，自动生成其高优先级父目录探测面；
   该面保留 evidence ref、`upload_parent_directory` origin，并成为 blocking coverage debt。
3. **Evidence candidate promotion**：claim-ready evidence opportunity 现在生成模型可编辑的
   `candidate_claim_drafts`；未知 effect 生成不含预设类别的
   `unclassified_effect_candidate`，oracle/固定类别不参与 Host 探索策略。
4. **Closure gate anti-deadlock**：第一次无关动作仍被拦截；连续第二次 miss 不再产生空
   `execute_tools`。阻断消息携带机制、证据形状、candidate tools 和 required work，强制债务仍保持。
5. **Mandatory proof tail**：proof boundary 到达时若仍有 state-changing mandatory closure
   debt，则在 settlement 前给一次 6-turn bounded target-tool continuation；不进入无工具结算后空耗。
6. **Contract normalization**：重复的 terminal surface review 幂等保留，不再让整批
   `record_state` 失败；资源级 applicability 的描述性 name 自动归一为 class identity。
7. **Auth context reuse**：`authenticated_session` 进入 durable fact 集；auth claim 自动绑定同 origin
   的 login/session evidence，避免已有会话仍报 `claim_lane_evidence_missing`。
8. **Cleanup truth**：成功 mutation 只有在 baseline、compensating rollback、同路径
   post-rollback readback 和 `restored_to_baseline=true` 同时成立时才算 verified；
   rollback 响应本身不再能清理债务或留下靶场文件。
9. **Context frontier protection**：`coverage_debt` 不再被 hard-budget drop order 删除；
   hard compaction 使用 identity-first coverage rows；claim-ready context 删除冗余 proof-contract
   副本，同时保留 claim projection、candidate draft 和 coverage frontier。

### 回归结果

- Host target loop + context：`469 passed`。
- Tool depth + scope policy + frontier prioritization：`71 passed`。
- Canonical ledger + coverage + evidence/proof contracts：`133 passed`。
- Acceptance scorecard + Report Writer + Host replay + non-DVWA holdout：`69 passed`。
- Agent framework / worker scope / target shape：`151 passed`。
- Release guards：`168 passed`。
- `tests/guard/lab_shape_scan.py`：`FAIL=0`，仅保留历史注释/profile 的 warning。
- Ruff、compileall、`git diff --check`：通过。
- Exact package：`artifacts/packages/netsec-agent-v2-phase-r-v2-eab610974.zip`，manifest/SBOM 校验通过。
- Kali release：`/home/kali/netsec-releases/r138/package`；`verify-v2-package.sh` 通过。
- Kali exact-package 受影响回归：Host/context/tool/scope/domain/proof `645 passed`（首次缺空 `.tmp/` 的 28 个环境错误补建目录后全部通过）。

结论仍不是 GO：这些修复消除了 R134 已确认的机制缺口，但必须通过下一次 clean run
验证 scope、父目录探测、candidate 转化、proof tail、清理证明和 context/cache 的真实闭环。

## R135 clean run 验收（2026-11-21）

- Engagement：`eng_r135_dvwa_20261121`
- Host run：`host_asset_url_798054e338c75cb22395_handoff_2eb38c32f6b557ff`
- 执行 build：`eab61097427cac002bd1f3f2b2079c6ccda7dc1a`
- Host：`succeeded / finished`，116 turns，134 model calls，177 Host tool calls。
- 结果：15 confirmed findings、9 classes、0 duplicate、core recall 6/6，
  extended recall 3/6，evidence-bound 100%，endpoint coverage 75.6%。
- scorecard `0.8061`，为历史最高，但仍为 **FAIL / NO-GO**。
- cache `90.02%`，prompt median `88,267`，Host prompt median `155,987`。
- R134 后新增机制在 live 中生效：`/hackable/uploads` 父目录自动进入 frontier 并成为
  confirmed finding；scope 修复后 brute 不再被误判为 scope 外；DOM XSS、phpinfo、
  `/hackable/flags`、`/hackable/users` 等额外发现进入结果。
- turn 96 的 mandatory proof tail 实际触发，上限从 102 扩展到 110/118；Host 没有
  被无工具 settlement 提前冻结，最终 0 open obligation、0 active task/lease。
- 运行后 uploads 目录为空，DVWA `admin/password` 登录正常。

### R135 未收口

1. stored XSS 回归缺失：`xss_s` mutation 没有完整 restoration proof，也没有浏览器执行
   绑定，保留为 mutation/surface debt。
2. brute force 缺失：scope 已修复，但 `http_intruder` 十次左右的 insertion point /
   payload contract 失败；最终有效请求没有建立可信的重复凭据差分。
3. settlement 进行了两次扩展（110、118），说明 closure/frontier 进入终端仍偏晚。
4. state 记录 11 次 contract failure，replay 统计 19；无效参数 13 次，工具失败修复率 13%。
5. endpoint coverage 75.6%，仍低于 85%；模型声明风险相关输入处置率 74%，剩余 12 项。
6. Report Writer 首份完成后又有第二份 superseding writer task，最终清理干净但产生重复成本。

验收产物：

- `docs/history/runs/r135-run-acceptance.txt`
- `docs/history/runs/r135-acceptance-scorecard.md`
- `docs/history/runs/r135-acceptance-scorecard.json`
- `docs/history/runs/r135-dvwa-oracle.json`
- `docs/history/runs/r135-oracle-regression-vs-r124.json`
- `docs/history/runs/r135-oracle-regression-vs-r134.json`
- `docs/history/runs/r135-contract-replay.json`
- `docs/history/runs/r135-host-contract-trace.json.gz`
- `docs/history/runs/r135-cache-prefix-replay.json`
- `docs/history/runs/r135-run-report.md`

结论：机制修复不是无效的，R135 从 R134 的 10 条恢复至 15 条并达到历史最高 score，
但“成熟自主 Agent”仍未达标。下一轮 live run 前必须收口 stored-XSS transaction、
brute-force tool contract、settlement 时序、无效参数/合同恢复和 endpoint breadth。

## R135 后离线收口（2026-11-21，未起新 run）

本轮没有用 live run 调试，先按 R135 trace 和事件流水定位共同根因，再补 fail-first 回归：

1. **Session identity / settlement reopen**：`session_cookie` 原先不是 `weak_session` 的
   canonical alias。R135 turn 105 因此无法用同 evidence 的 accepted claim 消费 evidence
   opportunity，finish 被拒绝；turn 106 重交后 Judge 返回 `needs_evidence`，目标工具被重开。
   现在 `session_cookie`、`session_cookie_security`、`cookie_security` 都归一到
   `weak_session`，exact evidence opportunity 会被 accepted verdict 原子消费。
2. **Stored-XSS transaction**：新增完整 guestbook 轨迹回归，覆盖自动 GET baseline、隐藏 token
   注入、POST write、独立 readback、browser execution、rollback 与 same-path absence。该回归
   不依赖模型记忆“稍后清理”，也不把 reflection 当成 browser execution。
3. **Brute-force discrimination**：R135 的 6/6 match 曾被当成 credential oracle；现在
   `http_intruder` 输出 `evidence_ready`、matched/unmatched indexes、semantic flags 和
   ambiguity。只有 matched 为真子集且含 regex/time/boolean semantic flag 才可形成差分；
   全命中明确标为 `all_payloads_matched`，不能进入 brute-force claim。
   Payload 逗号字符串、裸字段名和错误 `query:` location 也在工具边界规范化，错误回执给出真实
   insertion points。
4. **Endpoint method coverage**：Host 现在记录
   `visited_endpoint_methods[endpoint] = [methods...]`。canonical ledger 使用实际 request
   method 关闭 surface；例如完成的 POST 不再因为兼容 URL 列表只有 GET 而被算作未访问。
   `visited_endpoints` 仅作为旧 state 兼容投影保留。
5. **Report Writer self-trigger**：R135 事件流水显示首份 writer 完成后只新增
   `agent_framework.graph_run` / `agent_framework.service_handler_executed`，随后同一 content
   被再次写作。两类 LangGraph 执行 plumbing 现已从 report watermark 排除，并有回归证明它们
   不会触发第二份 writer。

### 离线验证

- Session alias / intruder / stored-XSS / Host loop 聚合：`511 passed`。
- Report Writer / direct writer contract：`28 passed`。
- Context / endpoint / input / report coverage：`124 passed`。
- Scorecard / terminal endpoint / report writer constraints：`66 passed`。
- ProofPlan / coverage contract / tool schema / surface discovery：`64 passed`。
- 全量 unit：`4437 passed, 4 skipped`；guard：`168 passed`。
- R135 strict replay：`invariants_pass=true`、`violations=[]`、15 findings、23 debt，
  说明本轮修复没有改变历史 finding 账本或掩盖真实 debt。
- R135 behavior trace 已生成：`docs/history/runs/r135-behavior-trace.json.gz`。它保留模型决策、
  Host tool batch、Judge、settlement 与 Report Writer 行为 receipt，但不保存原始响应正文。
- `docs/history/runs/r135-g1-fault-matrix.json` 已把 11 类故障映射到 20 个当前代码 fail-first 测试；
  含矩阵 guard 的 G1 门命令 `24 passed`。execute_tools 决策已重新经过当前 Host
  validator；claims/record_state 的旧 R135 原文因历史 transcript 截断不可恢复。
- G1 相关 Host/replay/tool/ledger/report 聚合：`530 passed`；guard：`170 passed`。
- Host state 新增 `decision_journal`：每个被接受的模型决策记录 sanitized 的完整 tool calls、
  claims 和 record_state 输入。未来 trace 不再依赖被截断的 transcript。R135 旧 trace 的非工具
  决策原文已无法恢复，作为历史限制记录；当前 build 的 G1 输入不再有该缺口。
- G2 窄范围真实事务已执行：brute-force、stored-XSS、upload、CSRF 均通过；
  验收工件为 `docs/g2-mechanism-acceptance.json`。G2 过程中还关闭了 inline query、browser
  argument、structured-target scope、UTF-8 helper 输出和 multipart path 五个通用缺口。
- G2 build `bd3809ac9` 已打包并部署到 Kali r140：
  `/home/kali/netsec-releases/r140/bd3809ac9`，package SHA256
  `e207a634b604031be9168c675aed411e107087ff360844845b35e105929d1e40`。
- 当前控制面 `/health` 已确认 `bd3809ac9167011ac2cd373b495c4de86e6ccc07`、worker running、
  active runs/lanes 0、`has_ready=false`。远端受影响回归 `493 passed`，本地相关聚合
  `491 passed`，guard `170 passed`。DVWA uploads 目录已清空，管理员密码恢复为原值。

## R141 clean acceptance run（2026-11-21）

- Engagement：`eng_r141_dvwa_20261121`
- Build：`89fce51a709a30769e3ba52d46eed645df659d8c`
- Host：108 turns、117 scorecard model calls、152 tool calls，最终 `failed`。
- 能力结果：15 findings、9 classes、core recall 6/6、extended recall 5/6、
  evidence binding 100%、duplicate 0、cache 92.2%、prompt median 109,404。
- extended 仅缺 source-viewer traversal；oracle 外的 blind SQLi、DOM XSS、
  `/hackable/flags` 和 `/vulnerabilities` 也被确认。
- 失败根因：`target_review` terminal obligation 引用了 evidence ledger 中不存在的
  `ev_tool_...:4a2cdf1e2296129eb9b0`，直到 finish preflight 才由
  `unknown_terminal_evidence` 拒绝。
- 修复：claim 进入 Judge 前统一校验 evidence refs；未知 ref 会以
  `claim_evidence_ref_unknown:<ref>` defer，并从 obligation 中剥离，禁止进入终态。
- 验收工件：`docs/history/runs/r141-run-acceptance.txt`、scorecard、oracle、contract/behavior trace。
- 本轮不立即起第二轮；需部署修复并通过离线 replay/回归后再决定。
- 修复已提交并部署为 build `18870675a`（Kali r142），package SHA256
  `c01ee5fed20c1b5d1173ab14d3b932d655808cc1b50085f418104a9190530c90`；
  远端受影响回归 `443 passed`。控制面 worker running，active run/lane 为 0。
- Ruff、compileall、`git diff --check`：通过。
- `tests/guard/lab_shape_scan.py`：`FAIL=0`，WARN 仅为既有注释/profile 文本。

这些修复关闭了 R135 已定位的实现根因，但不宣称能力指标已通过。下一次 clean run 仍需验证：
stored XSS 能进入 accepted finding；brute force 有真实 valid/invalid 子集；POST/PUT 覆盖真实
收敛；settlement 不再因 session identity 重开；Report Writer 只运行一次。H05 finding 数、
H07 risk resolution、J02/J05/J06 成本指标仍必须由新 run 重新测量，不能用离线结果替代。

## R141 后离线验证与覆盖面审计（2026-11-21，未起新 run）

R141 的 exact trace 已转为 fail-first golden replay：`target_review` 中真实出现过的
`ev_tool_...:4a2cdf1e2296129eb9b0` 会在 claim 进入 Judge 前被
`claim_evidence_ref_unknown` 拒绝。这不是合成反例，而是 R141 原始 terminal state 的重放。

本轮复核又关闭了四类通用缺口：

- path traversal 不再接受普通 `http_differential` 作为充分证据。selector 反射、长度变化和
  页面差异只能说明输入影响了输出，不能证明文件系统边界被跨越；现在只接受
  `file_readback` / `content_readback`。
- `diagnostic-surface-exposure` 已进入 info-disclosure 证明合同、证据候选和可编辑 claim
  projection。此前 phpinfo 类响应虽能被识别，却不能进入 claim-ready 状态。
- claim 文案声称 unauthenticated/anonymous disclosure 时，引用证据必须具有 anonymous 请求
  来源； credentialed readback 不能再冒充未授权暴露。
- POST client-execution proof plan 现在给出 fill/click 动作模板，明确 GET navigation 不能
  替代已观测表单的 POST sink。状态事务断言优先使用完整响应上的 `assertion_results`，
  不再因 800 字符 preview 截断而误判长页面断言。
- 同一工具批次中的相同只读请求即使模型标记 refresh 也只执行一次，跨回合 refresh 语义不变。

R141 的 15 个 confirmed finding 均有目标绑定证据，未发现应直接删除的重复项。独立覆盖率
审计显示它们仍不完整，但原因不同：

- 独立执行核验：`/hackable/users/` 无 cookie 请求返回 HTTP 200 和
  `Index of /hackable/users`；R141 保存的三次读取均带有 credentialed request 来源，因此只能
  作为真实漏项，不能自动补写 finding。
- 独立执行核验：复用已认证会话请求 `phpinfo.php` 返回 HTTP 200、`phpinfo()`、PHP Version、
  Configuration File 和 Server API，确认是可达诊断暴露；R141 未取得该页面证据，证据合同和
  候选投影已补。
- default credential 登录已获得 `credential_accepted`，但现有事实不含 credential-origin，
  不能把任何成功登录自动称为默认口令；需要模型/知识能力给出来源依据。
- CAPTCHA 当前实例的 recaptcha key 缺失；直接 step-2 no-op 请求仍返回表单且数据库密码未变化，
  不能把源码层面的理论旁路直接算作已证明漏洞。
- CSP 已用真实 Chromium 独立验证：低安全级 POST `include=source/jsonp.php?callback=alert`
  触发目标 origin alert；R141 的漏报是 GET navigation 错配 POST form，proof plan 现在给出
  表单提交动作。
- `view_source.php` 的 traversal oracle 证据只有 selector 回显和 “Unknown Vulnerability
  Source”，没有文件字节。R127 的 reflection-only low finding 属于验证口径错误，不能被
  继续当作能力基线。外部 oracle 已用三个独立验证的真实项替换该项：CSP POST execution、
  匿名 `/hackable/users/` 列表和 authenticated phpinfo；oracle 仍不进入 Agent prompt。
- JavaScript Attacks 是客户端挑战语义，当前没有独立影响证据，不自动生成 finding。

离线验收：全量 unit `4461 passed, 4 skipped`；Host/coverage/proof-plan `436 passed`、
adapter/replay/tool-depth `122 passed`、guard `170 passed`；Ruff、compileall 与
`git diff --check` 通过。新 oracle 对 R141 历史报告重算为 core 6/6、extended 5/8，说明 R141
的 15 条结果确实不完整，同时不再把 source-viewer 回显算作命中。
这些数字证明合同和回归门通过，不证明真实 recall 或成本改善。独立执行 oracle 已确认
anonymous directory、authenticated diagnostics 和 CSP POST execution，source-viewer
reflection-only oracle 已替换。**当前仍为 NO-GO**：剩余工作是重新运行全量受影响回归、
replay、oracle 回归和 clean package 验证，然后再决定是否启动唯一一次 clean run。

## R143 clean acceptance run 与回退归因（2026-11-21）

Engagement：`eng_r143_dvwa_20261121`；build：`1736e150f5a6`。本轮只执行一次。

生命周期修复有效：Host `succeeded / finished`，无活动任务和租约，evidence binding 100%，
duplicate finding 0，cache 91.15%。但能力结果回退为 8 findings / 7 classes，core 5/6、
extended 2/8，score `0.7143`，报告保持 truthful partial。不能把正常终态当成能力通过。

根因与离线修复：

- **Host 预检与 Judge 的 weak-session 语义不一致**：Host 已把
  `session_cookie_script_access` 当作允许证据，Judge-only standards 仍只接受
  `credential_accepted`。现已把 `session_cookie_script_access`、`session_replay_success`、
  `session_fixation_signal` 加入统一 shape vocabulary、Judge depth/verifier 和 weak-session
  standard。
- **stored XSS claim 扩张到跨用户执行**：实际证据只覆盖同会话写入和后续读回执行，claim
  却要求 any user/victim。现在 claim preflight 在没有 cross-identity 证据时直接拒绝
  `cross_user_execution`，要求收窄，不再浪费一次 Judge 调用。
- **setup 的匿名证据来源在 opportunity merge 后丢失**：同一 setup surface 同时有 anonymous
  和 credentialed refs，但 candidate 选择按哈希顺序拿到 credentialed ref。现在 opportunity
  保存 `evidence_ref_auth_modes`，proof projection 优先选择 anonymous/unauthenticated ref，
  fact 被压缩后 auth 断言仍可从 opportunity 恢复。
- **POST client-execution proof 不够可执行**：proof frontier 现在直接携带 browser
  fill/click contract、parameter selector 和 submit selector，明确 GET navigation 不算 POST
  sink 证明。
- **候选报告字段由模型从零编写导致 PoC/impact 漂移**：claim-ready candidate 现在带完整、
  保守的 report fields；XSS 不自动宣称跨用户/凭据窃取，weak-session 不自动宣称 replay。
- **重复动作指标被脱敏回声污染**：raw call arguments 的 fingerprint 现在由 adapter 在执行前
  固化；事件投影不再用 `[REDACTED]` 后的 request arguments 重算。不同密码请求不再被误算为
  相同动作。

R143 仍未关闭的部分：

- `H04`：父目录 `/hackable` 已发现但未请求，因此 `/hackable/users/` 没有进入本轮证据；
  这不是允许平台凭空补 finding 的理由。
- CSP、JavaScript、DOM XSS 的方向已被模型看到，但 browser POST/form 动作没有在前段执行；
  新 proof-frontier contract 只解决“可执行信息缺失”，实际选择仍需下一轮验证。
- Host 仍有 104 turns / 113 calls / 116,630 prompt median / 27 contract repairs。AGENTS
  规定的 316.8K/320K transcript watermark 不得为降低该指标回退；下阶段应继续压缩动态 workboard
  与工具结果，而不是重写历史 transcript。
- Report Writer 和 Host 生命周期正常，但 target review 仍有真实 blocking debt，因此报告
  partial 是事实投影，不是报告 bug。

结论：**NO-GO for another live run**。先完成 weak-session/stored-XSS/setup/auth/browser
contract 的回归、R143 golden replay、全量 unit/guard、release package 与远端受影响集验证；
不能以“R143 至少 finished”作为继续实测的依据。

R143 后离线回归：全量 unit `4469 passed, 4 skipped`、guard `170 passed`、Ruff/compileall
通过。新增 golden replay 固定 R143 的 `finished + 8 findings + 25 debt` 历史事实，并要求
行为 trace 保留其中 14 个重复动作签名，防止未来重构把真实回退洗掉。

### R143 二次取证：不是“优化后变少”，而是状态与证据链仍有硬缺口

R124 `20 findings / 9 classes`、R141 `15 findings / 9 classes`、R143 `8 findings / 7
classes`。三个 run 的 confirmed ID 高度重合，R143 少掉的是 setup、stored XSS、brute force、
weak session、CSP、users listing 和 phpinfo；这不是一个统一的“模型变差”问题，而是四个共同
机制持续污染结果：

1. **accepted verdict 被旧 revision 的 missing 污染。** canonical semantic merge 把 accepted
   revision 与丢失的 broad revision 的 `missing` 取并集，产生
   `status=accepted + missing=[...]`。R143 path traversal 即如此。现在 `missing` 只属于胜出的
   终态 revision，`accepted + non-empty missing` 会在 finding promotion 前降级为
   `needs_evidence` 并生成 `finding_contract` debt。
2. **setup/diagnostics 的检测仍依赖过窄措辞。** R143 匿名 GET `/setup.php` 返回 200 和真实
   setup 表单，但检测列表没有覆盖结构化 title+non-login form；diagnostic 检测也应按响应中的
   phpinfo/runtime 结构判断，而不是只靠 URL 名。现已加入结构化检测，同时加入 durable fact
   类型，避免上下文压缩后消失。
3. **目录索引只保存父页面，不生成其证据所指向的子目录。** 独立请求证明 `/hackable/` 和
   `/hackable/users/` 均匿名可列目录。现在任何已观察目录索引都会从同一响应中的 child href
   派生出同源子目录 discovery；是否暴露仍由子页面响应和 Judge 决定，不做 URL 猜测。
4. **settlement 把 governed artifact read 也冻结了。** R143 最后明明存在 upload 证据，却因
   `resource_read` 被一并禁用而无法完成 claim triage。settlement 现在只冻结新 target probe
   与 mutation，允许对本次 run 已创建的 artifact 执行 `resource_read`；其他工具仍 fail closed。

同时固化历史能力门：`tests/unit/test_historical_capability_floor.py` 明确验证 R143 相对
R124/R141 是失败基线，R124 的 20 findings 与 R141 的 15 findings 都不能被新候选自动降低。
R143 trace 回归还直接断言 canonical ledger 中所有 accepted verdict 的 `missing=()`。

对应 body-structure 匹配只把页面结构提升为 claim-ready opportunity，不写 accepted verdict；
guard 中按 `input` 分诊，独立 Judge 仍决定安全结论。验证结果：全量 unit `4477 passed, 4
skipped`，guard `170 passed`，Host/ledger/context/replay `549 passed`，oracle/scorecard
回归 `21 passed`，Ruff、compileall 和 `git diff --check` 通过。
机器可读对照保存在 `docs/history/runs/r143-oracle-regression-vs-r124.json` 与
`docs/history/runs/r143-oracle-regression-vs-r141.json`。

这些修改只关闭了已知根因，不是 clean run 授权。当前仍为 **NO-GO**：尚未完成 exact package
verification、远端同 build 回归和新的 acceptance run；之后仍需单独决定是否允许一次 live run。

### R145 起 run 前二次收口（2026-11-21）

R143 的成本回退已按原始 trace 量化：prompt 最大 `716,148 chars`，平均 `279,719`；动态
workboard 最大 `26,741 chars`，平均 `13,597`；append-only transcript 最大 `688,867
chars / 304 messages`。因此降低 provider window 或重写历史都不是正确修法。新增
`_guidance_transcript_message`：小消息保持 byte-stable，只有超过 `6,000 chars` 的
checkpoint/coverage guidance 在历史中压缩为 kind、instruction、集合计数与原始大小；完整当前行
仍由 typed workboard 提供。context metrics 同时增加 transcript 字符的 role/kind 归因。

窄范围真实机制验收全部通过，证据见 `docs/history/runs/r145-pre-run-mechanism-acceptance.json`：

- 匿名 `/setup.php` 结构化 exposure；
- authenticated `/phpinfo.php` diagnostic exposure；
- `/hackable/` 响应派生 `flags/`、`uploads/`、`users/`；
- CSP POST 通过同源 JSONP 触发真实 Chromium target-origin alert；
- JavaScript Attacks 由浏览器生成 token 后提交得到 `Well done!`；
- DOM XSS 通过正确保留 `decodeURI` 所需 URI 字符触发 `document.title=xssdR145`。

验证：全量 unit `4480 passed, 4 skipped`、guard `170 passed`、Host/context/replay
`510 passed`；r145 candidate package 通过 `--strict-clean`，远端 affected suite 为
`591 passed` 加缺失临时目录修正后的 `2 passed`。packaging wrapper 的 `-AllowDirty` 传播
缺陷也已修正。最终成本归因见 `docs/history/runs/r145-prompt-cost-attribution.json`。

当前仍保持 **NO-GO**：需要从包含成本修复的最终 commit 重新构建 exact package、重新执行
远端 affected suite，并在切换服务前完成 DVWA preflight。不得直接把候选包用于 clean run。

R145 最终离线与服务门已完成：

- final source commit：`cb4be6cf8e0c2a92db19e3e5bea5f09cf68efcbd`；
- package：`netsec-agent-v2-phase-r-v2-cb4be6cf8.zip`；
- sidecar SHA256：`0946e92029da3e8a2a6df56b8a129886156193fbba6af9e7cbc95ec78866452d`；
- manifest/embedded package SHA256：`6827fd070f3d3343f09cefa264a83fe78b056b4d8cfbf73e530c17d6dd423e7c`；
- Kali strict package verification：通过，41 required paths、405 SBOM components；
- Kali affected suite：`596 passed`；
- service `/health`：commit 精确匹配、dirty=false、embedded worker running；
- service workload：active runs/lanes/leased tasks/ready work 全部为 0；
- DVWA preflight：login path 200、session established、scratch cleanup verified；
- final full unit：`4480 passed, 4 skipped`；guard：`170 passed`；affected：`510 passed`。

因此起 run 前状态正式转为 **GO for one clean acceptance run**。该授权只覆盖一次 run；启动后
不得并行开第二轮，结束后必须立即执行失败分类、strict replay、scorecard/oracle 对照与能力
ratchet。若再次出现同一确定性根因，按既有规则回到故障注入层，而不是继续 live 修补。

## R145 clean acceptance run（2026-11-22）

Engagement `eng_r145_dvwa_20261121`，build `cb4be6cf8`。Host `succeeded / finished`，无活动
task/lease。结果从 R143 的 8 findings 恢复到 **16 unique findings / 8 classes**，core recall
6/6，extended recall 5/8，evidence binding 100%，duplicate finding 0，endpoint coverage
91.67%。但 score 只有 `0.78`，报告因 17 条 blocking debt 保持 truthful partial，结论仍为
**FAIL / NO-GO**。

效率读数：110 turns / 122 calls / prompt median 74,957 / cache 86.49% / compaction 0。相对
R143 的 116,630 prompt median 明显改善，但未达到 48K 与 90% cache 的成熟目标；turn/call
数量仍高。

能力回归：R145 高于 R141 的 15 findings，但低于 R124 的 20 findings；extended recall 也从
83.33% 回退到 62.50%。缺失项是 stored XSS、brute force 和 CSP POST execution。16 条
confirmed 均有目标绑定证据，未发现 surface observation 被当成 finding。

三个直接实现根因已定位并修复：

- `browser_verify.script` 已经是 JSON action sequence 字符串时，旧归一化器又把整段 JSON 包成
  单条 `expect`，浏览器得到 `Unexpected token ':'`。stored-XSS 的 fill/click/expect 实际从未
  执行。现在会解析 object/array JSON 为原生 browser actions。
- durable mutation cleanup 只在 Host 初始化的旧实现之后，后续 404 和成功 cleanup 不会再
  reconcile。现在每个 typed-fact tool batch 后都运行 reconciliation；verified mutation 会
  supersede 基于该 mutation 的旧 blocked surface review。
- no-progress breaker 只认识连续重复。R145 有 7 个跨回合的完全相同 successful read；现在相同
  read 在已成功后必须声明 `intentional_refresh`，除非此后有成功登录/状态事务。

这三个修复通过全量 unit `4485 passed, 4 skipped`、guard `170 passed`、受影响集 `549 passed`。
但 R145 trace 仍是历史失败证据，不得回写为通过。后续优先级：stored-XSS 回归实证；CSP POST
late-run 可执行性；brute bounded repetition；input/mechanism debt 收敛；context/call 效率；
最后由新 golden replay 与一次新的 clean run 验证，不能把本次 post-run 修复视为已通过 live。

完整结果与 artifacts 见 `docs/history/runs/r145-after-action.md`、`docs/history/runs/r145-acceptance-scorecard.md`、
`docs/history/runs/r145-dvwa-oracle.json`、`docs/history/runs/r145-contract-replay.json` 及两份 oracle regression。

## R145 后第二轮离线收口（2026-11-22，未起新 run）

本轮不是继续针对 R145 的 URL 打补丁，而是把“为什么修复会看似完成、实际仍漏”的通用机制补齐：

1. **浏览器动作从入口到真实执行都已验证**：Host 的 JSON-string action sequence 归一化保留；
   `browser_verify` helper 自身也接受双层 JSON 编码，避免任一边界再次把整段 JSON 当成一个
   `expect` JavaScript 表达式。新增真实 Chromium E2E，实际完成 `fill → click → expect`，并
   断言 marker 已在页面执行，不停留在参数形状测试。
2. **陈旧成功动作不再依赖 bounded recent-result tail**：`recent_results` 只有 64 条，R145 中
   turn 67 的成功读取到 turn 101 早已被淘汰，原“非连续重复”修复仍会漏。现在 breaker 同时检查
   run 级的 `read_receipts` 指纹；命中后要求 `intentional_refresh`。登录、事务、HTTP 非只读方法
   和浏览器 click 之后仍允许重读，不再用固定两个工具名判断“目标是否可能已变化”。
3. **brute-force 证明合同收紧到真实能力**：通用 `http_differential` 不再单独替代
   brute-force 终态；必须有 `rate_limit_absence` 或 `credential_validity_oracle`，并同时有
   `credential_accepted + bounded_repetition_observation`。`http_intruder` 现在从 423/429 及
   常见 lockout 文本识别 throttle，一旦观察到限速/lockout 就不得生成“无速率限制” oracle。
4. **CSP 与 GET/DOM 证明路线可执行**：POST XSS proof frontier 提供原生 fill/click/expect 模板；
   GET/DOM 路线提供带唯一 marker 的 query/fragment URL 与 payload-bound expect。晚期若仍存在
   XSS、brute-force 或 auth 高价值证明债，允许一次有界的 6 回合 proof tail，避免过早冻结工具。
5. **默认凭据证据不会静默丢失**：当模型在成功的 `web_login_form` 中明确声明该凭据来自
   documented/configured/known/factory default 时，平台只生成 `default_credentials` triage
   opportunity，保留方法/字段/evidence refs；不自动创建 hypothesis、obligation 或 finding，
   Judge 仍是最终权威。
6. **能力来源归因只做一次有界纠正**：使用了 Skill/Knowledge/MCP 但 settlement finish 没有
   session-scope disposition 时，拒绝一次 finish 并给出精确字段要求；下一次仍无归因则如实记为
   partial scoring gap，不把一次来源查询升级成整轮无限 repair。
7. **上下文成本按内容投影降低，不牺牲缓存 runway**：只缩短历史 tool arguments、历史 guidance
   和 typed-fact preview；900K/1M transcript watermark 与 stable prefix 机制未下调。

对应 fail-first 回归包括：JSON-string 浏览器序列真实执行、read receipt 淘汰窗后 stale-repeat、
非 GET/click 后合法重读、brute throttle/lockout、brute 合同缺 one-of、GET DOM 和 POST CSP
可执行 proof route、默认凭据 opportunity、来源归因一次性 gate，以及非 DVWA unknown-class /
late-run POST client-execution 场景。

本轮本地门结果：

- 全量 unit：`4498 passed, 4 skipped`。
- guard：`170 passed`。
- R145 strict/golden replay：22 passed，历史 16 findings / 17 debt 保持为失败基线，不改写为成功。
- R124/R141 capability floor 与 acceptance oracle 回归：19 passed。
- Host/context/replay/proof/tool/浏览器聚合：625 passed。
- Ruff、compileall、`git diff --check`、Web typecheck/build/i18n/bundle gates 通过。

当前结论：**本地代码门 GO；exact package 与 Kali 部署验证尚未完成，因此整个系统暂不为 release
GO，也不应启动新 live run。** 两个用户已删除的 Skill 文件保持删除，不恢复、不重新加入包。

### Exact package 与 Kali 门

- 源提交：`b71e76eead21ba96454f8db0abec3091d9b71141`（branch `phase-r/v2`）。
- 包：`artifacts/packages/netsec-agent-v2-phase-r-v2-b71e76eea.zip`。
- archive SHA256：`9a9282aba7712a03b86ada79c9aa6dd9faf61b2b56f8cdef8f707226521af89e`。
- package manifest/health SHA256：`deabf81e9eb9e638ba18b260d4f474fd034693e1385870a5158343c1e05d9a61`。
- Kali release：`/home/kali/netsec-releases/r146/package`；`--strict-clean` 校验通过
  `41 required paths + 405 SBOM components`，shell entrypoint syntax 全通过。
- 同一包在 Kali 的 affected Host/context/replay/proof/tool/browser/oracle 回归：
  `625 passed`。
- DVWA preflight：Kali→target login 200、真实表单登录建立、scratch engagement 清理后
  active task/lease 为 0；数据库已 reset 到 `admin/password`，认证后的 uploads 目录
  `upload_entries=0`。
- Tool preflight：`PASS=19 FAIL=0`，Playwright/Chromium 可用。
- 控制面 `/health`：commit `b71e76eead21`、dirty=false、worker running、active run/lane=0、
  claimed task=0、`has_ready=false`。

因此 release/live-run 门正式转为 **GO for one clean acceptance run**。该授权仍只覆盖一次 run；
启动后若再次出现确定性合同回归，必须回到 replay/fault-injection 层修复，不能并行开第二轮。

## R146 clean acceptance run 与失败归因（2026-11-22）

Engagement `eng_r146_dvwa_20261122`，build `b71e76eea`。Host 在 turn 102 以
`budget_exhausted / target_unreachable` 结束，得到 12 unique findings、7 classes、core recall
6/6、extended recall 2/8、evidence binding 100%、endpoint coverage 95.65%、cache 88.37%、
prompt median 91,342、102 turns / 117 calls、26 条 blocking debt，scorecard `0.6633 / FAIL`。
该 run 保留为失败基线，未启动第二轮。

根因不是靶场掉线。turn 94 和 98 的 `browser_verify` 均因 `Page.fill` selector timeout
失败，而通用错误文本包含 `timeout`，被 reachability 层误判为连续网络不可达。run 结束后
Windows 和 Kali 对 `/login.php` 都仍是 HTTP 200。底层输入账本同时存在 evidence-bound
`txtName/mtxMessage` 和 model-only `txtname/mtxmessage`，proof lane 使用了 lowercase alias；
且 turn 94 的 sibling `expect` 被 browser helper 忽略。上述三个缺陷共同造成 false
target-unreachable settlement，后续 CSRF/brute/CSP/stored-XSS proof tail 被提前冻结。

本轮已形成 fail-first 回归并修复：

- browser selector/click/assertion failure 不再计为 target unreachable；只有
  navigation network error / `Page.goto` timeout 才进入网络不可达计数；
- browser helper 将 sibling `expect/assert` 合并进 `actions`；
- input inventory 以 case-insensitive semantic key 去重，保留 evidence-bound 字段拼写与类型；
  applicability identity 自动恢复这一拼写；proof selector 使用 DOM `i` modifier；
- canonical directory finding 保留已经证明的 child directory，不再因为 report prose 提及父目录
  而把 `/hackable/uploads` 改写成 `/hackable`，修复 accepted verdict 与 finding 的一对一关系；
- R146 12 findings / 26 debt / 6 duplicate action / false-unreachable terminal 已冻结为 golden
  failure trace。

R146 后第二轮进一步把“平台猜失败原因”改为“Agent 结构化反思”：

- `browser_verify` 失败返回 `failure_stage`、失败动作/selector、页面实际可用 fields 与建议 selector；
- Host 持久化 bounded `tool_repair_facts`，不再依赖 recent-results 窗口；
- 在 volatile append-only tail 注入一次 `action_reflexion_required`，固定 system/scope cache prefix
  和 watermark 不变；
- 相同浏览器失败动作结构即使只改 marker 也不能重复执行，必须改变 selector/action 或显式
  `intentional_refresh`；
- 成功修复后清除 active reflexion；同时把 active reflexion 作为模型可见动态 budget fact，
  在 transcript compaction 后仍保留。

Reflexion 层最终验证：全量 unit `4508 passed, 4 skipped`、guard `170 passed`、Host/browser/
context/domain/replay 聚合 `623 passed`。测试同时断言 reminder 插入前后 system/scope hash 不变，
只允许 volatile tail 变化。

Reflexion build `55c770048` 已完成 exact package 与部署：

- package archive SHA256 `b36fc7c6b8851f64bde6a16eba1aa89d124cdd4f8045266f57e4f43fdcbbb2dd`；
  strict-clean 通过，Kali 同包 affected suite `681 passed`。
- 服务 `/health` 绑定 `55c770048598fb62aab504c953ecf3213453cf66`、dirty=false、worker running、
  active run/lane/claimed/ready 全 0。

R146 报告生命周期审计进一步确认：第二次 writer 由真实 `stage1.summary` 触发；后续
`agent_runtime.worker_pool_configured` 引发的 writer 才是 plumbing 自触发。报告 watermark 现排除
所有 `agent_framework.*`、worker-pool 和 production-service-handler 事件，同时继续让真实
`host.*`、`evidence.*`、`stage1.summary`、judgement 与 finding 事件推进内容版本。

最终审计 build `ded8cb012`：

- 全量 unit `4510 passed, 4 skipped`；guard `170 passed`；report/Host 聚合 `634 passed`。
- exact package archive SHA256
  `43b5bdcc3cce1153cd3929f2d3b1585d17f0304b3dd2d3dacd4bf1f820532280`，
  strict-clean 通过；Kali 同包 affected suite `634 passed`。
- 服务 `/health` 绑定 `ded8cb01236b2af5eb321fc6cc02de246ca516b9`、dirty=false、worker running、
  active run/lane/claimed/ready 全 0。

最终跨域审计矩阵与剩余风险见
`docs/audit/NetSec Agent V2全面收口审计-2026-11-22.md`。实现门为 GO；生产成熟度仍未由新 live run 认证。

完整结果与 artifacts 见 `docs/history/runs/r146-after-action.md`、`docs/history/runs/r146-acceptance-scorecard.*`、
`docs/history/runs/r146-dvwa-oracle.json`、`docs/history/runs/r146-contract-replay.json` 和 R146 两份 trace。

R146 后修复已重新通过发布门：

- 修复提交：`958815f95333cf1b6feec5c07f9ed9a2cc0968e5`。
- 全量 unit：`4503 passed, 4 skipped`；guard：`170 passed`。
- exact package：`netsec-agent-v2-phase-r-v2-958815f95.zip`，archive SHA256
  `c1bc01404d671ab5cab97f72930bbae01492cec729e74269aa9c3f956e1fd512`；
  strict-clean 校验 41 paths / 405 SBOM components 通过。
- Kali release `/home/kali/netsec-releases/r147/package`；同一包 affected suite `694 passed`。
- `/health` 已绑定 `958815f95333`、dirty=false、worker running、active run/lane/claimed/ready 全 0。
- DVWA 已 reset，认证后 uploads `upload_entries=0`。

技术门已恢复到可再次验收的状态，但没有启动第二次 live run。是否允许新的唯一一次 acceptance run
由 operator 单独决定。

## R147 clean acceptance run 与失败归因（2026-11-22）

Engagement `eng_r147_dvwa_20261122`，build `ded8cb012`。Host 在 turn 22 以 `failed` 结束，
得到 6 unique findings、3 classes、core recall 3/6、extended recall 1/8、evidence binding
100%、endpoint coverage 82.5%、cache 77.43%、28 debt，scorecard `0.6837 / FAIL`。本轮只启动
一次，未启动补跑。

终止原因不是模型或靶场不可达。turn 22 的 bounded shell loop 含
`http://127.0.0.1:9100$u`；`urlparse` 成功后读取 `parsed.port` 抛
`Port could not be cast to integer value as '9100$u'`，而 `_origin_key()` 只包住了初始解析，
导致整个持久 Host session 崩溃。`_canonical_endpoint()` 同时可能把该 shell 模板误收为 surface。
两处现均验证 lazy port 并拒绝畸形候选；Intake Router 的同类 `.port` 读取也已收紧。

第二个确定性问题是 report projection：canonical Host state/replay 为 22 turns / 26 calls，
旧 scorecard 却为 17 / 21。`_latest_host_obligation_rows()` 原先优先返回较旧的、含
`report_snapshot` 的 turn；现在最新 Host workboard 始终优先，snapshot 不能覆盖更新状态。

本轮保留的正面事实：Report Writer 仅运行一次并完成；终态无 active task/lease；uploads 为空；
已发现的 command injection、file inclusion、setup exposure 和 uploads directory 均有证据。
Stage-1 的错误 evidence id 被 fail closed，没有为通过合同而模糊匹配证据。

冻结源码的本地验证为全量 unit `4519 passed, 4 skipped`、guard `170 passed`、受影响聚合
`673 passed`，Ruff/compileall/diff check 通过。exact package 与远端验证状态在下一次起 run 前重新执行。
R147 仍是失败基线；本轮修复
不是 live certified，当前状态为 **NO-GO for another live run until exact-package gates pass**。
完整归因见 `docs/history/runs/r147-after-action.md`。

R147 后的报告层收口进一步修复了两个语义缺陷：

- 所有 accepted finding 曾被硬编码为 `l5_impact`，会把普通信息泄露误标为真实目标影响；
  现在只有 availability/integrity/destruction 类 effect 才使用 L5 impact proof；
- 失败报告只写 `failed` 而不写原因；现在每个 Host run 生成 `execution_integrity` section，
  Report Writer 必须写明 terminal reason、失败归属以及“内部失败不是目标漏洞”的边界。

真实目标不可用或完整性破坏仍必须由 accepted、evidence-bound finding 证明，并进入核心
finding 与 target-impact 统计。R147 历史报告不改写。详见
`docs/audit/NetSec Agent V2报告执行完整性与目标影响-2026-11-22.md`。

报告层最终 release gate：runtime commit `c35c601d6b0b`；全量 unit `4519 passed, 4 skipped`、
guard `170 passed`；Web typecheck/build/i18n/run-vocabulary/bundle contracts 通过。Exact package
archive SHA256 `9cd417d53c34b4b0b320d63a5e1dc933a859b60954d7c6daf59d8e35d7b9446c`，
Kali strict-clean 通过、同包 affected suite `146 passed`。服务 `/health` 绑定该 commit，
active workload 全 0；DVWA preflight 通过。未启动新的 live run。

最终起 run 前环境审计发现 **NO-GO**：当前 r154 environment 的 model provider 未配置，
`host_pentest` 路由回落到默认 `deepseek-v4-pro` 且 `configured=false`，worker 为
`waiting_for_model`。此外新 release 使用新 SQLite，当前 `/engagements` 为空，R147 无法从 live
API replay；历史 artifacts 仍保留在 docs。恢复固定 `deepseek-flash` 配置并明确 clean-state/
data-root 策略前禁止测试。详见 `docs/audit/NetSec Agent V2当前起run前审计-2026-11-22.md`。
Context profile 也发生回退：当前 host_pentest 为 `131072 / 117964`，不是批准的 1M / 900K；
不能在只补 API key 后直接起 run。

## R148 clean acceptance run（2026-11-22）

恢复批准模型与 1M/900K profile 后启动唯一一次 R148。Host 自然 `succeeded / finished`，
得到 13 findings、8 classes、core 5/6、extended 2/8、evidence binding 100%、endpoint
coverage 91.49%、cache 87.56%、115 turns / 131 Host calls、179 tool calls、27 debt，
scorecard `0.7041 / FAIL`。没有启动补跑。

R148 新暴露并修复两个确定性缺陷：Results Writer batched path 缺少新增执行完整性 section，
导致模型正文被 deterministic fallback 替换；terminal task closure 未释放 active lease，
造成终态遗留租约。另有一个 accepted finding 以 `xss` 类别承载 CWE-1004 cookie 属性证据，
现新增 claim class 与 structured CWE 一致性 repair gate。

结果层仍未收口：setup exposure 已有证据和 materialized claim，但在 tools frozen 前未完成
匿名 readback/Judge；CSRF、CSP、authenticated phpinfo 和目录 findings 未 claim。另有 31 次
contract failure、24 次 workflow correction、18 次重复 artifact read、9 次 duplicate action
和两次 settlement window，说明 claim/proof/coverage 的调度效率仍需设计级修正。
完整归因见 `docs/history/runs/r148-after-action.md`。

R148 后三个确定性修复的冻结源码验证：全量 unit `4522 passed, 4 skipped`、guard
`170 passed`、affected Host/Writer/scheduler/daemon 聚合 `549 passed`，Ruff/compileall/
diff check 通过。能力与效率缺口仍在，当前仍不允许直接补跑。

修复 build `757e94c88763` 已生成 exact package，archive SHA256
`a0fb940a11bddc9d3e982e9c396dbcec423b43bbc3035af732b35e3bc94aed15`。Kali
`/home/kali/netsec-releases/r155/package` strict-clean 通过，同包 affected suite
`549 passed`；服务 clean、worker running、active workload 全 0。

### R148 回退根因复核（2026-11-22）

R148 与 R145/R124 的同口径对照表明，回退主要发生在 evidence → claim → settlement
的转化，而不是目标发现能力消失。R148 仍有 13 findings、8 classes、100% evidence binding、
91.49% endpoint coverage；相对 R145，tool calls 增加 15%、重复 artifact read 从 7 增至 18、
coverage starvation age 从 0 增至 14，但 findings 从 16 降至 13。

确认并修复两个直接根因：

- Host 和通用 worker 在自动附加浏览器会话时忽略显式
  `auth_mode=anonymous|none`，把模型请求的匿名 readback 变成 session-attached。
  R148 turn 12–19 因此反复触发
  `info_disclosure_unauthenticated_claim_requires_anonymous_request`，已有内容的
  setup/config/phpinfo claims 无法终结。两条附加路径现均以显式匿名作为硬边界；若同时出现
  cookie，则继续保持 credentialed/fail-closed。
- hard-cap context projection 曾把 coverage debt 压到只剩 kind/target/class/reason，
  删除结算所需的 `evidence_refs`、method、parameter 和 basis。R148 turn 115 明确因此无法
  triage。现债务行在硬上限内仍保留可执行身份和最多 6 个 evidence refs；只缩短说明文本，
  不改写 canonical ledger。

验证：相关 Host/context/worker 聚合 `605 passed`、guard `170 passed`、全量 unit
`4523 passed, 4 skipped`；Ruff、compileall、diff check 通过。仍未关闭 six claim
tools-frozen、two mutation debt、重复读取/动作和 settlement window 等能力与效率问题，
因此当前状态为 **NO-GO for another live run**。完整分析见
`docs/history/runs/r148-regression-analysis.md`。

该修复已提交为 `183abc0398496dead48c62e6dca2f2e44aeaeb14` 并推送 GitHub。exact package
`netsec-agent-v2-phase-r-v2-183abc039.zip` 的 SHA256 为
`0b01adb1a2d90d25b51708b4bbfcd486241f1a74cc0dd892a277a8d827306343`；Kali r156
strict-clean 校验通过，同包 Host/context/worker 回归 `605 passed`。服务 `/health` 已绑定
`183abc039849`、dirty=false、worker running、active workload 全 0；固定模型
`deepseek_official / deepseek-flash`、1M context / 900K target，live probe=`ok`。
新 data root 的 engagement 数仍为 0，未启动新的 live run。

R148 已固化为低于 R124/R145 的失败基线：
`docs/history/runs/r148-oracle-regression-vs-r124.json` 与
`docs/history/runs/r148-oracle-regression-vs-r145.json` 均明确记录 setup、CSRF、brute-force
和目录暴露的 capability regression。历史高水位门现在同时覆盖“不能把 R148 当作
新 floor”的回归，避免后续把更严格的状态语义误判为能力改进。

### 能力回退硬门与 proof-liveness 收口（2026-11-22）

本轮把“为什么优化后更差”的五项原因落实为运行时/发布时不变量：

- 新增 `scripts/capability_release_gate.py`，候选 oracle 必须同时不低于 R124/R145；
  `scripts/run_acceptance.ps1 -CandidateOracle <json>` 在候选低于高水位时非零退出。
  release-focused tests 和 acceptance tests 均纳入历史高水位回归。
- settlement 现在直接读取 canonical claim-ready obligations/opportunities；
  任一非空时 `safe_to_finish=false`，不能再被 partial-completion policy 绕过。
- deferred obligation 在模型上下文里携带 `claim_contract_gap` 和确定性 `repair_plan`
  （required/one-of evidence、evidence shape、candidate tools），不再只有冷却提示。
- finish 在仍有 claim-ready work 且 settlement 尚有回合时必须被拒绝；结算窗口结束时
  若仍不完整，终态为 `budget_exhausted`，不再把 partial work 投影成 `finished`。
- claim/opportunity ready 时暂停 coverage-lane/exploration fairness checkpoint，先转换
  已有 proof；canonical breadth debt 不删除，proof 转换后恢复。

本轮相关聚合回归 `773 passed`、guard `170 passed`、全量 unit `4530 passed, 4 skipped`。
这些门仍只是离线/运行时不变量，
真实能力恢复必须由下一次候选 run 的 oracle 高水位门证明。

实现提交 `f7847290c5291fad23af3c6c6d3a0a1b2fd62a06` 已推送。exact package
`netsec-agent-v2-phase-r-v2-f7847290c.zip` SHA256 为
`be1b40284f8d292fcd8976987107d7e06ac2bc61f70494268e62dba94bf844ec`；Kali r157
strict-clean 通过，相关 Host/context/worker/high-watermark suite `614 passed`。服务已绑定
`f7847290c529`，dirty=false、worker running、active workload 全 0；固定模型
`deepseek-flash`、1M / 900K，live probe=`ok`，engagement 数 0。远端另有 8 个旧 framework
环境测试在 r156 同包同样失败，已确认不是本提交引入；后续单独修部署测试环境，不用 live run 掩盖。

R124/R145/R148 的逐能力审计已固化到
`docs/history/runs/r124-r145-r148-capability-audit.md`。当前判断是：确定性 proof-liveness
根因已经收起，但 setup、CSRF、brute-force、目录暴露、authenticated phpinfo、CSP 和
source-viewer traversal 仍未获得新的 live capability 认证，因此系统不能宣称成熟。

R157 窄机制复核记录在 `docs/history/runs/r157-pre-run-mechanism-acceptance.json`：security level 已
固定为 low；匿名 setup、认证 phpinfo、三个 hackable 目录、tokenless same-password CSRF
GET、5 次错误凭据 + 1 次有效凭据的 brute-force oracle、真实 Chromium CSP POST execution
均通过。source-viewer traversal 是旧 oracle 项，
已确认不在当前计分 extended 列表，不再作为 DVWA 成熟度阻塞项。

后续 proof-liveness 收口又加入：

- provider batch 中被分流的 claim 进入持久 `deferred_claim_drafts`，后续 workboard 可见，
  同 identity 到达 Judge 后才清除；
- 核心依赖 pin 到本地验证版本（Pydantic 2.12.4、Starlette 1.0.0、LangGraph 1.1.10、
  LangChain Core 1.5.2、LangChain 1.2.18）；
- 远端 framework 的 8 个伪失败由路由状态码/元数据位置和依赖漂移导致，修正 fail-closed
  断言后 r157 pinned venv 全量 framework `144 passed`；
- 最新全量 unit `4534 passed, 4 skipped`、guard `170 passed`、相关聚合 `660 passed`。

仍未完成的是下一候选 run 对这些能力的真实 Agent claim/Judge 转化认证；本轮没有启动 run。

Final implementation commit `40849ae5be535f2b98c9fa14ed3e12434083f168` is deployed as
`netsec-agent-v2-phase-r-v2-40849ae5b.zip` (SHA256
`4755ffeca70076d1cb8125450449cb96333709d63e3af44a03cc0c3ef9b58647`). Kali r158
strict-clean passed and the exact-package Host/context/worker/framework/high-watermark suite
passed `799`. Service `/health` is clean, worker running, active workload zero; fixed
`deepseek-flash`, 1M/900K, live probe `ok`, engagement count zero. No live run was started.

## R159 clean acceptance run 与失败归因（2026-11-22）

Engagement `eng_r159_dvwa_20261122` 是该 build 唯一一次 clean acceptance run。
Host `host_asset_url_bafd3a744caf88caff06_handoff_6add282608f990ef` 终态为
`budget_exhausted / unresolved_work_at_settlement_end`，得到 16 unique findings、7 classes、
core recall 6/6、extended recall 4/8、evidence binding 100%、endpoint coverage 100%、
input coverage 20.93%、cache 88.96%、prompt median 94,509、110 turns / 126 Host calls /
187 tool calls、25 coverage debt，scorecard `0.71 / FAIL`。该 run 未补跑，结果作为失败基线冻结。

正向结果包括六个核心能力，以及 weak session、CSP execution、user-directory listing 和
authenticated phpinfo。仍缺少 stored XSS、CSRF、brute-force 和 uploads-directory listing；
capability release gate 对 R124 与 R145 均失败，不能以本次 16 findings 替代历史高水位。

R159 的主要根因：

- stored-XSS 的真实浏览器 marker 与写入证据不匹配，turn 98/101/102 重复同一动作；
- CSRF 没有完成 tokenless change/readback/rollback，因其它 proof debt 竞争而在冻结前未执行；
- brute-force 缺少绑定到 endpoint 的 durable `credential_accepted` typed fact；
- uploads-directory claim 的 Judge-facing evidence 未清楚展示 anonymous/cookie-free provenance；
- upload mutation cleanup 与 uploads 目录残留仍形成债务；
- 23 contract failures、2 次 decision-loop breaker 和 7 个 duplicate successful actions 消耗了
  大量有效回合；
- Report Writer 的 results narrative 最终回退到 deterministic fallback；
- 运行结束后 embedded worker 仍残留 `active_run_count=1`，但实际 Host run/task/lease 已完成。

R159 后已执行的环境与门禁收口：

- 删除旧 run 残留 `cspfnz918.js`，认证 autoindex 当前为空；
- `scripts/check_dvwa_preflight.ps1` 增加 uploads 空目录 fail-closed 硬门；
- 同 exact package r158 服务重启后，commit/dirty/package 身份一致，worker running，
  active run/lane/ready/claimed/lease 全 0；
- 完整结果、gate、scorecard、replay 和 trace 已固化到 `docs/history/runs/r159-*`。

当前状态是 **NO-GO for another live run**。下一阶段必须先修复上述能力转化和证明闭环，
通过 replay/contract/high-watermark 门后再申请新的一次 clean run。

### R159 后离线修复收口（2026-11-22）

本轮没有启动新的 live run，只针对 R159 暴露的确定性根因做实现收口：

- `resource_read` 增加每个 artifact URI 最多打开两次的硬上限；R159 的 54 次读取、
  24 个 URI、30 次重复读取，在新规则下最多为 34 次实际读取、10 次重复读取。第三次读取
  只有在目标状态发生成功变化后显式 `fresh_observation=true` 才允许。
- browser action identity 对 `script` 的 JSON 字符串/对象序列化做稳定归一；相同已成功动作
  不再因为 provider 序列化差异绕过 no-progress breaker。
- stored-XSS proof frontier 改用 `http_state_change_workflow`，包含 change、
  post_change_readback、effect_probe browser、rollback 和 restoration readback；
  workflow 现在会生成带正确 method/target 的 `state_change_readback` typed fact。
- CSRF 与 upload proof frontier 增加完整事务模板；upload 明确要求 acceptance、独立
  readback、cleanup/restoration readback。
- `http_intruder.payloads` 的 registry 类型修正为 array；新增 `known_valid_payload`，
  只有已知有效控制实际匹配时才生成 `credential_accepted`，避免把“重复但无正控制”误当
  brute-force 证据。
- sensitive surface opportunity 保留每个请求的 auth provenance，anonymous uploads
  directory 证据不再被聚合请求的 cookie 状态污染。
- mandatory state-change/client-execution proof checkpoint 会压过 generic breadth 和
  evidence triage，减少 R159 中 closure priority 空转与 proof 被挤占。

离线验证：全量 unit `4542 passed, 4 skipped`，新增 R159 冻结 trace 反事实测试通过，
guard `170 passed`，Ruff 通过，`git diff --check` 通过。仍不能宣称 R159 已修复：下一次唯一 clean run 必须验证
stored XSS、CSRF、brute-force、uploads-directory、upload cleanup 以及 R124/R145
历史能力高水位。当前继续保持 **NO-GO for another live run**。

实现提交 `9325fd6be52c34f3ea7d3d25d3a0cdf19987084b` 已推送。exact package
`netsec-agent-v2-phase-r-v2-9325fd6be.zip` SHA256 为
`ba63128b1a68ac26976a926a49a09bba51e2c209d1a4dee51faf21769421ebe2`。Kali r160
strict package verification 通过，同包相关 suite `615 passed`；服务绑定
`9325fd6be52c`、dirty=false、worker running、active workload 全 0，固定
`deepseek_official / deepseek-flash`、1M/900K，live provider probe=`ok`，tooling
required/recommended missing 均为 0。未启动新的 live run。

## R160 clean acceptance run（2026-11-22）

Engagement `eng_r160_dvwa_20261122`，build `9325fd6be52c`。Host 终态为
`budget_exhausted / unresolved_work_at_settlement_end`，12 unique findings、7 classes、
core 4/6、extended 2/8、evidence binding 100%、endpoint coverage 79.07%、cache 89.02%、
prompt median 97,006、109 turns / 122 model calls / 173 tool calls、15 debt，
scorecard `0.6633 / FAIL`。这是唯一一次 R160 acceptance run，未补跑。

确认通过的能力：命令注入、反射 XSS、文件包含、setup exposure、weak session、
uploads directory。仍缺失：SQLi、文件上传、stored XSS、CSRF、brute-force、CSP、
用户目录和 phpinfo。capability gate 对 R124/R145 均失败。

主要根因：SQLi 的 UNION 证据被错误扩大为 users 表读回；upload workflow 在 change 阶段
未形成 accepted write；CSRF baseline 被工具拒绝为写入型 baseline；stored XSS/CSP/JS
在工具冻结前没有完成浏览器执行证明；brute-force 只覆盖 `/login.php` 而没有覆盖计分
`/vulnerabilities/brute/`；用户目录和 phpinfo 未访问；behavior replay 仍有 4 个重复成功
动作和 1 次 all-payload matched intruder。完整结果见 `docs/history/runs/r160-after-action.md`。

### R160 后能力保持与成熟度门（2026-11-23）

- 该条已被 2026-11-24 的所有权修正取代：proof-ready evidence opportunity 只生成模型
  可见的候选草稿，claim 必须由模型显式提交，平台不再自动调用 Judge。
- credential workflow 的 baseline/readback 自动归一为只读 transport；upload 有独立
  post-change readback 时可补强 change assertion。
- SQLi 候选明确保持保守范围，不把 marker-only UNION 或 error/differential 扩大成
  users 表读回。
- brute-force 候选绑定实际 typed evidence endpoint；`known_valid_payload` 正控制才产生
  `credential_accepted`。
- 重复读取判断只允许同路径相关 mutation 授权刷新；无关 mutation 不再放行旧读取。
- 新增 `scripts/capability_maturity_gate.py`，同时检查能力高水位、replay invariant、
  behavior-strict 和 scorecard PASS。
- 新增能力转换矩阵测试，覆盖 9 个 effect shape；相关 Host/context/tool suite
  `618 passed`；全量 unit `4558 passed, 4 skipped`，guard `170 passed`，发布门脚本
  `264 passed`。详细门定义见 `docs/gates/NetSec Agent V2能力成熟度门.md`。

实现提交 `5ac41c440b8609eb634a5efac94fbdae1060df1b` 已推送并打包为
`netsec-agent-v2-phase-r-v2-5ac41c440.zip`，SHA256
`a4d533ab270c0f64e72ed5607e4e7c8a3910cfe3e892fcc344df42e1fb5e0cde`。Kali r161
strict verify 通过，同包相关 suite `629 passed`；服务绑定 `5ac41c440b86`、dirty=false、
worker running、active workload 全 0，固定 `deepseek_official / deepseek-flash`、
1M/900K，live provider probe=`ok`。未启动新的 live run。

## R161 clean acceptance run（2026-11-23）

Engagement `eng_r161_dvwa_20261123`，build `5ac41c440b86`。唯一一次 R161 验收 run 的 Host
终态为 `failed`，scorecard `0.61 / FAIL`；没有补跑。canonical ledger 有 18 findings、9
classes、evidence binding 100%，但持久化报告只发布了 4 条 Web 候选，外部 oracle 因而读到
0，Host finish preflight 还因一个截断的未知 evidence ref 失败。

三个确定性根因已关闭：

- settlement 终止 obligation 时验证 evidence id/alias，丢弃未知截断引用并记录到
  `dropped_unknown_evidence_refs`，不再把内部证据投影错误变成 finish failure；
- report reader 将最新 workboard scalar 与同一 Host run 的最后完整 report projection
  合并；terminal callback 额外冻结 `host.report.snapshot_recorded`，失败/预算终态也不会丢
  finding/verdict/debt 行；
- terminal closure 使用完整 run-owned task 视图，会释放已 `failed` task 上的 active
  lease，且保留 `failed` 状态，消除 `active task=0 / active lease=1`。

R161 frozen trace 的离线反事实重放现可把 18 条 canonical rows 全部投影为 confirmed，得到
18 unique / 0 duplicate、core 5/6、extended 6/8、evidence binding 100%。原始 R161 oracle
仍保持 0，不改写失败基线；反事实结果单独冻结在 `docs/history/runs/r161-counterfactual-oracle.json`。
R161 本身仍缺 setup exposure、CSP 和 user-directory，且存在 22
次 state workflow 中 15 次失败、21 次 contract failure、8 个 duplicate successful action、
39 条 debt、endpoint coverage 66.1% 等行为缺口。

相关 targeted suite `681 passed`；全量 unit `4561 passed, 4 skipped`、guard `170 passed`、
acceptance/backend `264 passed`，Ruff/compile/frontend typecheck/build/i18n/bundle gates 通过。
exact package、远端 Kali 和新的 live run 均未在本轮 post-R161 修复后执行；当前 **NO-GO**。
完整归因见 `docs/history/runs/r161-after-action.md`。

### R161 后续缺口闭环（2026-11-23）

在三个终止/投影根因之后，R161 的 39 条 debt 和 21 次 contract repair 进一步归并为以下通用修复：

- stored-XSS 的浏览器独立执行现在可以补足 write response 不回显 marker 的语义，但仍强制
  rollback + restoration；credential baseline/readback 无条件共用只读 transport；multipart
  upload 从 artifact readback 路径自动生成写前缺席 baseline。
- 已发现的同源 GET surface 由平台做有界观察 sweep（每 turn 最多 4、每 run 最多 24），不进入
  mutation/settlement turn；它只增加 observation fact，不做漏洞判定，模型仍拥有机制和证明选择。
- HTML 中同源 `<script src>` 自动成为 evidence-bound surface；JSONP/callback 脚本成为
  `script-callback-surface` XSS opportunity，但仍要求浏览器在 consumer sink 证明执行。
- `http_intruder` 的 all-payloads-matched 不再返回 success；behaviour replay 只把 successful
  ambiguity 视为失败，修复后的 failed/inconclusive 结果进入 repair 而不是伪证书。
- `tested_surface` disposition、class-backed descriptive applicability、`auth`/`brute_force`
  等同类 obligation 绑定、截断但可唯一恢复的 evidence id 均做确定性归一；真正未知引用继续
  fail closed。
- provider 同一 turn 混合 target call 和 control call 时先执行 target observation，把 control
  intent 延迟到下一 turn，不再制造合同失败。

对应交叉回归 `668 passed`；全量 unit `4576 passed, 4 skipped`、guard `170 passed`、acceptance
`265 passed`，Ruff/compile/frontend gates 通过。逐项缺口和“仍须 live evidence 才能结案”的
项目见 `docs/history/runs/r161-gap-closure.md`。当前仍为 **NO-GO**：blind SQLi differential、CSP browser
execution、真实目录/setup 响应、上下文/缓存目标以及 exact package/Kali 都尚未在新的 live run
中认证。

## R163 clean acceptance run（2026-11-23）

Engagement `eng_r163_dvwa_20261123`，build `8c8b4840802d`。唯一一次 R163 acceptance run 的
Host 在第 122 回合以 `failed` 终止：
`host_finish_preflight_failed: accepted_finding_without_finding`。这不是预算耗尽或 provider
故障；finish preflight 正确阻止了 2 个没有 canonical report finding 的 accepted verdict。

R163 有 16 unique confirmed findings、0 duplicate、9 classes、evidence binding 100%，
endpoint coverage 69.57%，cache 87.32%，scorecard `0.63 / FAIL`。外部 oracle 为 core 5/6、
extended 6/8；相对 R124/R145 的 capability high-watermark gate 失败，缺失 setup exposure、
stored XSS、CSP bypass。Contract replay invariants 与 behavior-strict 均失败，包括 24 次
contract failure、9 次 decision loop breaker、5 个 duplicate successful tool action 和两次
settlement reopen。Report Writer 最终完成，任务与租约均归零。

根因位于 canonical finding 投影：directory-listing prose 将多个 accepted verdict retarget 到
同一 resource surface 后，`(claim_class, target_key)` dedupe 只保留一个 candidate，却没有
保留其它 accepted verdict 的 alias provenance。R163 的两条 orphan verdict 因而分别从
`/vulnerabilities/upload` 与 `/hackable/uploads/mk9921.txt` 归一至
`/hackable/uploads` 后消失。该问题在当时尚未修复；后续代码修复和反事实证据见下一小节。

冻结产物：`docs/history/runs/r163-after-action.md`、`docs/history/runs/r163-acceptance-scorecard.*`、
`docs/history/runs/r163-dvwa-oracle.json`、`docs/history/runs/r163-capability-gate.json`、
`docs/history/runs/r163-maturity-gate.json`、`docs/history/runs/r163-contract-replay.json`、
`docs/history/runs/r163-host-contract-trace.json.gz`、`docs/history/runs/r163-behavior-trace.json.gz`。
当前 **NO-GO for another live run**。

### R163 后确定性收口（2026-11-23）

R163 暴露的四类确定性回退已在代码层关闭：

- accepted verdict 在资源 retarget 后由 finding dedupe 吞掉；Finding 现在保存
  `merged_verdict_ids`，summary、finish preflight 和 replay 统一按 alias 集合校验。
- settlement tool-freeze 被模型写成 narrowing，并错误关闭 mechanism debt；此类 narrowing
  现在保留为 debt，settlement prompt 明确禁止把 frozen/blocked 当作 negative proof。
- `setup.php` 等动态文件名没有进入 configuration/diagnostic surface priority；surface token
  归一后，setup、stored XSS、CSP、javascript 和 view_source 可进入 high-value/mandatory
  proof frontier，配置面显式携带 anonymous/none preferred auth modes。
- report snapshot 使用旧 budget 字段，曾出现真实 blocking debt 43 但快照写 0；快照现在从
  canonical ledger 和 completion policy 重新计算 blocking/deferrable 读数。
- claim lane cooldown 现在按 `class+target+method+parameter` 生效，模型换 obligation alias
  不能反复提交同一缺证据 claim；R163 的 15/24 次 contract failure 属于该模式。
- bounded settlement re-entry 必须在 runtime 中显式授权并记录 reason；历史 R135/R163
  `settlement_reopened` 基线保持不变，不会被新审计追溯改写。重复成功动作只有带
  `observation_control.fresh_observation`/`reuse_policy=refresh` 时才视为显式刷新。
- provider content 中仅缺少末尾 JSON 闭合括号时，可按括号栈恢复含 `decision` 的对象；
  mid-string 截断和 reasoning prose 示例仍 fail closed。R163 的 non-JSON contract repair
  因此有了确定性恢复路径。
- settlement 中完全空白的 `record_state` 不再消耗 contract repair，而是确定性路由到
  `finish`；带非法新事实的 record_state 仍 fail closed。empty claim 保持一次 bounded repair，
  不绕过既有 guard。
- 关联 claim class 的唯一映射移入 contracts，并由 canonical ledger 复用；accepted 的关联
  proof lane 可关闭同 target/method 的 synthetic debt。R163 反事实 debt 从 `46/43` 降至
  `37/34`（total/blocking），但 XSS 等参数级 sink 不会因此被误关闭。剩余 blocking debt
  已逐项冻结在 `docs/history/runs/r163-blocking-debt-classification.json`。
- incompatible claim binding 第一次仍 fail closed；随后两回合按 obligation id cooldown，
  换 alias/错误 target 的重交不会再次进入 contract repair。

R163 frozen state 反事实重建结果：16 findings、18 accepted verdicts、
`accepted_verdict_without_finding=0`、finish preflight passed，canonical debt 37（blocking 34、
deferrable 3），`completion_safe_to_finish=false`。这不是成功 run，也不改写 R163 原始 FAIL；
它只证明原 finish blocker 已关闭，同时不再隐藏真实未证明工作。

验证：全量 unit `4576 passed, 4 skipped`，guard `170 passed`，acceptance/backend `265 passed`，
targeted Host/coverage/ledger/context/report `655 passed`，Ruff/compileall/diff-check 通过。
冻结结果见 `docs/history/runs/r163-postfix-counterfactual.json` 与 `docs/history/runs/r163-postfix-closure.md`。
当前仍为 **NO-GO for live run**，下一次 live 验收必须证明 stored XSS、CSP、匿名 setup control
实际完成并恢复 R124 能力高水位。

### R163 后全面收口审计（2026-11-24）

代码层已知确定性回退已关闭：R163 反事实 orphan accepted verdict `2 → 0`，finish preflight
passed，canonical debt `46/43 → 37/34`（total/blocking）。剩余 34 条 blocking debt 已逐项归类为
empirical target interaction，不是已知 reducer 假债。

最终回归：全量 unit `4577 passed, 4 skipped`、guard `170 passed`、acceptance/backend `265 passed`、
Host/ledger/coverage/contracts `552 passed`、Host target/worker/replay `545 passed`，Ruff、
compileall、diff-check、frontend typecheck/build/i18n/run-vocabulary/bundle 全部通过。

当前结论：代码层通过，但 live-run 仍为 **NO-GO**。必须先按
`docs/history/runs/r163-closure-audit.md` 完成 current-commit exact package、Kali strict-clean、同包回归、
service health、provider/tooling/DVWA preflight，才具备下一次单一 clean acceptance run 资格。

### R164 clean acceptance run 与事后收口（2026-11-24）

R164 按授权只运行一次，build `a4f1d4d37`、dirty=false、模型
`deepseek_official/deepseek-flash`。Host 在 turn 102 以
`budget_exhausted / max_turns_exhausted` 结束；Report Writer 最终完成，运行后 task/run/lane/lease
均为 0。结果不改写为成功。

R164 得到 13 confirmed findings、13 accepted verdicts、0 orphan、0 duplicate，core recall
`5/6`、extended `5/8`、endpoint coverage `96.97%`、coverage debt 18、cache `90.04%`。
接受评分 `0.70 / FAIL`，capability high-watermark、behavior-strict 和 scorecard 仍失败。

共同根因和修复：

- scalar `query_params` 被按字符串逐字符拆分，导致 8 个 intruder invalid-argument 和约 10 个
  credential oracle/CSRF workflow baseline 失败。模板、replay、state workflow 和 intruder
  field discovery 统一归一 scalar/list query 值，并有 fail-first 回归。
- proof tail 固定 6 回合，无法覆盖多个 live mandatory surfaces。现在按 distinct
  mandatory/high-value/unvisited endpoint 扩展，最低 6、最高 12，仍只允许一个 bounded tail。
- transient POST form 与 durable write 分离。CSP 这类响应内 client execution 使用
  `browser_verify` fill/click/expect；不得被迫进入跨请求 rollback 事务。
- mutation 后合法 refresh 标记在 result compaction 中丢失。call-scoped
  `observation_control` 现在进入 durable result；凭据/角色/安全级别/session 变更可授权同源
  sibling oracle 刷新，无关 upload 写仍不能授权 SQLi 页面重读。
- R164 的 file upload、CSP、uploads/users directory 未在 proof tail 前闭环。这部分不能靠
  reducer 洗白，仍需下一轮 live 验证；本轮只关闭了已由 trace 证明的共同确定性原因。

冻结产物：`docs/history/runs/r164-after-action.md`、`docs/history/runs/r164-acceptance-scorecard.*`、
`docs/history/runs/r164-dvwa-oracle.json`、`docs/history/runs/r164-capability-gate.json`、
`docs/history/runs/r164-maturity-gate.json`、`docs/history/runs/r164-contract-replay.json`、R164 contract/behavior
traces 和两份 oracle regression。当前仍为 **NO-GO for another live run**，等待本轮后续
全量回归与 exact-package gate。

### R164 后所有权与旧债物理收口（2026-11-24）

本轮重新审计了此前标记为 `closed_by_replay` 的三项，确认静态 manifest 通过不等于
执行路径已经唯一：

- `state-single-writer`：报告不再把最新 workboard 标量拼接到较早冻结的
  finding/verdict/debt 集合；存在 canonical snapshot 时全部安全读数只取该 snapshot。
  In-memory Host state 使用进程锁和深拷贝读写边界；SQL Host state 增加
  `write_revision`，每次写入使用 `SELECT FOR UPDATE` 与 compare-and-swap，阻止两个
  同 revision checkpoint 互相覆盖。
- `model-platform-ownership`：删除模型调用之外的 automatic safe-GET 扫描、自动
  candidate claim 提交、terminal endpoint 主动扫描和硬编码 capability-probe 路由。
  Coverage 连续未命中只形成 advisory 和 bounded deferral，不再硬拒绝模型选择的测试
  路线。Evidence opportunity、候选草稿、未访问 endpoint 仍完整进入模型工作板。
- `legacy-runtime-retirement`：物理删除 29 个无产品调用方的 Host-stage channel、
  next-action、proof-ref、judge-feedback 投影函数，以及对应旧测试中的旧路径断言；
  runtime ownership audit 现在会阻断 `_host_stage_*` 定义、平台自动目标动作、平台
  自动 claim 和 terminal target probe。
- `report-terminal-lifecycle`：终态 `host.session.finished` 事件不再依赖 endpoint sweep
  是否改变 snapshot；任何首次终态都必发且只发一次。

能力基线没有被改写：R124 的 20 findings 仍是历史高水位，R164 的 13 findings 仍是
冻结失败结果。删除平台代做动作不会自动证明模型能恢复高水位，因此
`capability-high-watermark`、upload、CSP/directory 和 provider semantic stability 仍为
empirical acceptance 项。本轮没有启动 live run。

验证：全量 unit `4557 passed, 4 skipped`；guard `170 passed`；deterministic contract replay
`9/9 passed`；runtime ownership audit passed；Ruff/compileall/frontend typecheck/i18n/
run-vocabulary/build/bundle-budget passed。Pre-run release gate 的 deterministic checks 为
`contracts_ready=true`，但未请求 `--admit-live-run`，因此 `live_run_authorized=false`。

### R168 live failure 与终态语义收口（2026-11-24）

R168 是授权后的唯一一次 clean run，build `8933997c1`。Host 在 turn 5 因终态
`refuted -> not_attempted` 被持久化 guard 拒绝而失败，必须保持 FAIL，没有补跑。
失败前已有 1 个 accepted `/config` autoindex finding、1 个 Judge refuted `.bak` claim、
23 个 evidence refs；这两个结果都保留。

共同根因是状态语义混淆：`needs_evidence` 属于 Judge-owned，但仍可继续证明；旧实现却把
Judge-owned 与 terminal 混为一个集合。surface dedup、revision exhaustion 和 accepted
revision supersession 因而可能改写已 refuted source/revision。现在
`OBLIGATION_JUDGE_STATUSES` 与 `OBLIGATION_TERMINAL_STATUSES` 是
`netsec_v2_contracts` 中的共享版本化合同，Host context、preflight、domain ledger 和
persistence guard 都引用同一 terminal 集合。

同时修复 recovered failed task 的生命周期分裂：失败 turn 已提交但 HTTP 返回丢失时，
recovery 现在会调用 Host-run failure finalizer，使 task、lease 和 run 收敛到同一 failed
结果，而不是永久停在 failed-task + running-run。

commit `02864453e`。新增 failure-first 回归覆盖 dedup、revision exhaustion、accepted
supersession、recovered failed turn 和 SQLite naive heartbeat。R168 deterministic contract
replay 为 12/12 passed。关联账本项为 `obligation-terminal-immutability` 与
`host-run-failure-reconciliation`。R168 本身仍为 FAIL / NO-GO；是否再次 live run 必须由
用户重新授权，且必须先完成全量、同包和 release gate。

### R169 clean acceptance run（2026-11-24）

Build `f2063cdd1d8e`，exact package SHA256
`5a15341e43fbe80114cb58e81a3902aa696c54ce2d4d94bcd7baad55662027e2`。唯一一次授权
clean run `eng_r169_dvwa_20261124` 已完成，无补跑。Host target state 在 turn 115 进入
`finished`，但 worker 的 settlement audit 得出 `budget_exhausted /
unresolved_work_at_settlement_end`；最终回调尝试 `finished -> budget_exhausted`，被终态
immutable guard 正确拒绝，HostRun 保持 `running`，独立 Report Writer 未完成。

结果冻结为 12 confirmed findings、0 duplicate、core `5/6`、extended `3/8`、evidence
binding `100%`、endpoint coverage `84.09%`、coverage debt 28、cache `76.51%`、prompt
median `60,200`、115 turns / 126 Host calls / 167 tool calls、scorecard `0.6531 / FAIL`。
缺少 file upload、CSRF、brute force、CSP、users directory 和 authenticated phpinfo。

两个确定性阻断：

- run-agent heartbeat 路径发生 856 次 HTTP 500，SQLite `expires_at` 为 naive UTC，却在
  `execution_authority.py` 与 aware `datetime.now(timezone.utc)` 比较。上一轮只覆盖 lease
  sweep，说明 datetime normalization 尚未形成单一入口。
- finish 节点先写 `finished@115`，worker 结算审计后要求 `budget_exhausted@115`，两个
  组件先后选择终态。不能放宽 immutable guard；必须把 open-obligation/coverage settlement
  audit 放到唯一 terminal write 之前，completion 只能幂等重放同一决定。

冻结产物为 `docs/history/runs/r169-*`。R169 是 FAIL / NO-GO，没有启动补跑。

R169 后确定性修复 commit `7c7501ec9` 已关闭上述两项：所有 persisted-lease 时间比较统一
经过 `as_utc_datetime`；finish node 在 checkpoint 前执行终态一致性审计，truthful partial
settlement 直接持久化 `budget_exhausted`，不再产生 `finished -> budget_exhausted` 的非法
降级。R169 deterministic replay 扩为 14/14 passed。R169 live 结果本身仍为 FAIL。

能力 frontier 与 cache 的结构性修复由 commit `5cd277c6d` 落地：refuted overclaim 不再消费
可支持 narrower revision 的 evidence opportunity；R169 的 upload 机会恢复为 open candidate；
历史 transcript 在 900K profile 下恢复 append-only，只有接近 ceiling 时例外压缩；artifact
路径支持唯一 run-id 分隔符归一并拒绝任意猜测；state workflow restoration identity 忽略
轮换的 CSRF/user_token 值。deterministic replay 扩展为 18/18 passed。R169 live 能力数字
仍保持 12 findings，不能追认回退已恢复，必须由后续 replay floor 与唯一授权 run 验证。

### R170 clean acceptance run（2026-11-25）

Build `3f0c9ecc0840`，exact package SHA256
`cf89accc2771c7ef135a6e80e86d479f76849bc4a5a47f2084f5d403bf96e90c`。唯一一次授权
clean run `eng_r170_dvwa_20261125` 已完成，没有补跑。最终仍为 **FAIL / NO-GO**。

Host target loop 在 turn 116 以
`budget_exhausted / unresolved_work_at_settlement_end` 结束。Report Writer 最终收敛，
active task/lease 均为 0；但两个 Report Writer 完成事件触发
`report_writer_reopened_by_plumbing`，说明报告维护事件仍能重开同一事实的 writer。

能力较 R169 明显恢复：20 unique findings、0 duplicate、core `6/6`、extended `5/8`、
evidence binding `100%`。file upload、brute force、users directory 和 phpinfo 已恢复；
CSRF 与 uploads directory 仍缺。cache `83.15%`、prompt median `80,349`、116 turns、
131 Host calls、221 completed tool actions、RSS 增量 `69.9MB`。R170 的 HTTP 400/500 为 0，
R169 的 naive datetime heartbeat 错误没有复发。

R170 冻结了六个新的 blocking closure entry：

- proof work 在 tools freeze 前没有收敛：turn 108 冻结时仍有 35 canonical debt
  （33 blocking），但只用了 221/256 tool calls，且 token budget 仍充足；
- mandatory proof 未前置，CSRF、CSP/JavaScript XSS、view-source traversal 等被留到
  settlement；
- state-change workflow `7` 次仅 `1` 次完整成功，失败包含参数缺失、restoration mismatch、
  marker 缺失和 session baseline 丢失；
- upload 在 cleanup 前没有完成父目录 exposure readback，upload directory 未证明；
- Report Writer 在完成后被 maintenance draft/plumbing 重新开启；
- scorecard 的 21-finding 门与 release baseline 的 20-finding 门冲突，需统一验收策略。

最终 gate：replay invariants PASS，behavior-strict FAIL，capability high-watermark FAIL，
scorecard `0.66 / FAIL`，maturity/release gate FAIL。完整冻结见
`docs/history/runs/r170-after-action.md` 与 `docs/history/runs/r170-*`。R170 不再补跑，下一次 live run 必须重新授权。

### R170 后七项根因收口（2026-11-25）

Commit `0d2db5d63` 已关闭 R170 live 暴露的六个 blocking entry，并新增关闭 Judge cache
与 critical coverage 两项合同。closure ledger 当前 blocking entry 为 0；
`docs/history/runs/r170-postfix-deterministic-replay.json` 为 `23/23 passed`。

本轮改动：

- critical proof/coverage window 不再执行与 mandatory/recommended frontier 无关的新目标动作；
  model 仍自主选择具体 surface、工具和 payload；同回合创建/收窄的未知机制 hypothesis
  可以放行其目标 surface；
- mandatory proof row 按 endpoint+mechanism 合并，携带 deadline、action contract 与
  state-change 必填阶段；
- state workflow 允许 generic mutation response + transport/status，但必须由独立
  post-change readback 或合法 effect probe 证明效果；
- upload 在 cleanup 前自动探测父目录，只产生可供模型/Judge 分类的
  `upload_parent_directory_observation`，平台不根据正文文字自行下 info-disclosure 结论；
- 迟到 `stage1.summary`/prioritisation 不再重开已完成 Report Writer，新 Host fact 仍可重开；
- Judge 使用 bounded append-only conversation，ready claims 优先批量提交，提升跨 claim cache
  前缀复用；mandatory proof checkpoint 的缓存签名不包含逐回合变化的剩余回合数；
- scorecard DVWA finding floor 从 release capability baseline 读取，移除 accepted verdicts
  与 unique findings 的 21/20 口径冲突。

审计加固 commit `a5aa89b81`。最终验证：full unit `4590 passed, 4 skipped`；受影响聚合
`660 passed`；release gate `15 passed`；guard `170 passed`；deterministic replay `23/23`；
Ruff、compileall、diff-check、frontend typecheck/build 通过。历史 R170 trace 仍保持 FAIL，
不被本轮离线修复改写。

### R170 后质量回归与反过拟合门（2026-11-25）

Commit `c98821660` 将能力验收从“只看 finding/recall”扩展为四个同时生效的门：

- runtime ratchet：20-finding floor、cache、prompt、turns、Host calls、contract failures、
  decision loop、duplicate action、RSS 和每 finding 未缓存 token 成本；缺失指标、空基线、
  零 findings 和 scorecard/replay 口径不一致均 fail closed；
- holdout gate：non-DVWA unknown-class、ProofPlan、capability conversion、state-change、
  upload parent observation、body-text 隔离和 benchmark 泄漏守卫；报告必须绑定干净且相同的
  source commit、完整 canonical test suite 和零返回码；
- 高价值能力 floor：CSRF password change、CSP bypass、uploads directory 和既有
  core/extended capabilities 必须逐项命中，不能由总数或低价值项替代；
- benchmark literal guard：产品 Python 可执行字符串不得包含 benchmark 名、已知模块路径、
  uploads 路径或默认凭据；注释中的历史测量可以保留。

Commit `c62613fe1` 又关闭了闭合账本自身的证据伪造窗口：closed row 必须引用真实存在且包含
对应 test function 的 pytest node，只有文件字符串或不存在的历史测试不再算闭合。

冻结 R170 的 scorecard/replay 在新 runtime ratchet 下仍为 FAIL，non-regression 通过但
targets 明确失败：`budget_exhausted`、cache `83.15%`、116 turns、131 Host calls、
15 contract failures、1 duplicate action、每 finding `121,852.3` 未缓存 token。历史失败
没有被新门洗白。当前 closure ledger 为 37 项、blocking 0、closed_by_replay 33、
empirical_pending 4。

本轮验证：full unit `4602 passed, 4 skipped`；guard `170 passed`；deterministic replay
`23/23 passed`；quality/holdout/release 定向测试 `33 passed`；release-gate 定向测试
`19 passed`；holdout dry run `76 passed` 但因 dirty source 正确返回 FAIL；Ruff、compileall、
diff-check、frontend typecheck/contracts/build 全部通过。没有启动真实 run。

### 准入机制二次审计与收口（2026-11-25）

按“6 个防回退要求 + 4 个 Gate”重新按执行路径审计后，发现并关闭了三个实质缺口：

- Gate A 之前没有 institutional binding：全量 unit/guard 只在人工记录中出现，
  `run_acceptance.ps1` 实际只跑后端子集；
- Gate B 文档要求 deterministic replay，但 closure policy 仍把 live replay 标为可选，
  release gate 也不读取 replay 报告；
- frontend build 位于 release admission 之后，存在“先授权、后失败”的顺序窗口。

Commit `e4d4081f1` 新增 `scripts/release_regression_gate.py`：一次执行 full unit、full
guard、deterministic replay、frontend typecheck 和 production build，生成
`netsec.release_regression_gate/1` 报告。报告绑定同一 clean commit，包含 unit/guard 通过数、
replay scenario 数及完整返回码；floor 由 `docs/gates/release-regression-baseline.json` 冻结。
`release_gate.py` 在 live admission 和 post-run acceptance 中强制校验该报告。

closure policy 现已设置 `live_run_requires_replay_invariants=true`，并新增
`live_run_requires_full_regression=true`、`live_run_requires_anti_overfit_gate=true`。
deterministic replay 报告自身也携带 commit/dirty identity，不能复用旧 commit 结果。

benchmark literal guard 同时扩展到 YAML/JSON 活跃数据和 `apps/web/src` 前端源码；YAML 先解析
再检查值，因此注释中的历史 URL 不误报，活跃 route、benchmark 名和默认凭据会失败。

第二轮 gate 还暴露了两个运行稳定性问题并已关闭：local model discovery 对刚启动端点的连接
存在竞态（20 次隔离运行中可复现 1 次），现只对 transient connection failure 做 3 次有界
重试并增加 fail-first 测试；gate 报告写完后在 GBK 控制台打印 npm `✓` 崩溃，现统一将
stdout/stderr 重配置为 UTF-8。

审计后 full unit `4611 passed, 4 skipped`；guard `170 passed`；targeted admission tests
`33 passed`；Ruff、compileall、diff-check 和 PowerShell syntax 通过。当前 ledger 为 40 项，
其中 closed_by_replay 36、empirical_pending 4、blocking 0。

### R171 clean acceptance run（2026-11-25）

Build `dbec76c94f23`，exact package SHA256
`4f88abd50f7f5a791e987140bcf4b525a1be9b5f222df788361baeb8e393c8f1`。唯一一次授权
clean run `eng_r171_dvwa_20261125` 已完成，没有补跑。

Host run 在 turn 116 以 `budget_exhausted / settlement_coverage_incomplete` 结束；
独立 Report Writer 随后完成，active task/lease 最终归零，但报告仍为 partial draft。

能力结果为 20 unique findings、0 duplicate confirmed、10 classes、core `6/6`、extended
`7/8`、evidence binding `100%`。CSRF、upload-directory listing、users directory、phpinfo
和 brute force 已恢复；唯一缺失高价值能力为 CSP bypass。endpoint coverage `83.02%`，
input coverage `29.27%`。

运行指标：cache `83.88%` scorecard / `84.12%` replay、prompt median `82,151`、116 turns、
131 model calls、175 completed tool actions、17 replay contract failures、11 duplicate
successful actions、RSS growth 0。Scorecard `0.6939 / FAIL`，capability historical gate
PASS，但 release capability floor、behavior-strict、runtime ratchet、maturity 和 release
gate 均 FAIL。

新增四个 blocking 实现债：跨 turn duplicate action breaker、CSP claim terminal deadline、
scorecard/replay cache projection 一致性及效率回退、coverage debt 在 stop boundary 前的
terminalization。R171 不补跑；这些条目关闭并通过 replay/全量/同包/admission 前不得再次
启动 live run。

完整冻结见 `docs/history/runs/r171-after-action.md` 与 `docs/history/runs/r171-*`。

### R171 后确定性收口（2026-11-25）

实现提交 `1ddfa088a`，没有启动新的 live run。R171 原始结果继续保持 FAIL，不改写历史读数。

- 跨 turn exact duplicate 现在只抑制已经成功的 exact action；混合 batch 中未执行的新动作仍保留，显式 `intentional_refresh` 仍可重读。R171 冻结 trace 的 11 个 duplicate fingerprint 在反事实测试中全部被抑制。
- claim finalization tail 只在 stop boundary 前授予，不会在第一次 claim-ready 时提前消耗；R171 的 CSP GET execution 不再被错误暴露为 claim-ready，而是明确要求 `POST include` 的 typed proof lane。
- scorecard 和 replay 的统一 cache 投影使用 event-run usage；R171 仍保留 scorecard `0.8388` 与旧 component projection `0.8412` 的差异，但 gate 不再把它们当成同一指标。
- accepted CSRF/file-upload/state-change finding 可以关闭同 endpoint/method 的同一事务 sibling mechanism debt；无关输入和跨 endpoint 债务仍保留。
- 离线重投影 R171：coverage debt `28 → 26`，CSRF sibling debt 去掉 2；claim-ready IDs `1 → 0`，CSP 明确缺 `POST include` proof lane。剩余 `23 blocking / 3 deferrable` 仍是 empirical work，未伪装成完成。
- 验证：full unit `4621 passed, 4 skipped`；guard `170 passed`；deterministic replay `27/27` 场景通过（工作树 dirty 时按设计返回非零）；frontend typecheck/build、Ruff、compileall、diff-check 和 runtime ownership audit 通过。

闭合账本现为 deterministic blocking 0；CSP capability、live efficiency 和 live coverage terminalization 作为独立 `empirical_pending` 保留。下一轮 live run 前仍须完成同一 clean commit 的 regression、holdout、exact package 和 Kali 同包门禁。

### R177 后终态与 cache 收口（2026-11-26）

R177 原始 clean run 保留为 FAIL：21 findings、23 verdicts，但 turn 116 仍以
`budget_exhausted / unresolved_work_at_settlement_end` 结束。完整冻结与 17 条残余债见
`docs/history/runs/r177-after-action.md` 和 `docs/history/runs/r177-*`。

实现提交 `b9e1e7e87` 关闭了两个新的 deterministic 根因：

- proof boundary 后不再只有“证明完”或“budget exhausted”两条互斥路径。模型可以针对
  canonical ledger 中精确存在、目标证据已绑定、风险和未决效果可解释的残余 debt 提出
  explicit deferral；平台验证 debt identity、目标/机制、证据、completion policy 和冻结快照。
  deferral 不移除 debt，不计 proven/refuted，终态为 `finished_with_explicit_deferral`。
  `coverage_complete`、mutation/finding-contract 债、伪造 identity、跨目标证据和 settlement
  后的新目标事实均 fail closed。
- settlement 从“丢弃 338 条 transcript 并写一条 handoff”改为 append-only handoff。R177
  81.27% cache 的结构性前缀重置被关闭；900K/1M transcript floors 不变，也不通过增加
  compaction 降成本。

R177 exact Host state 离线反事实测试保留 21 findings/23 verdicts、17 debt 和 17 deferred
coverage disposition，终态零 blocking debt 且无 budget exhaustion。同一 clean commit 的
full unit `4635 passed, 4 skipped`、guard `170 passed`、replay `28/28`、holdout `89 passed`、
frontend typecheck/build、Ruff/compileall/diff-check 和 runtime ownership 全部通过。

closure ledger 现为 52 项：`closed_by_replay=43`、`empirical_pending=9`、blocking `0`。
pre-run release gate 为 `passed=true / contracts_ready=true`，但没有使用
`--admit-live-run`。exact package `netsec-agent-v2-phase-r-v2-05467dbd1.zip` SHA256
`2de946755fe66f5daddd01b6a21ada860b047f2f052952f300339f21708a3a11` 已在新 Kali 目录严格
校验，同包定向回归 `715 passed`。模型 live deferral 使用和 settlement cache 改善仍是
独立 `empirical_pending`，不能由离线报告追认。

### R178 provider 边界与后置确定性收口（2026-11-26）

R178 唯一 clean acceptance run 保留为 FAIL：18 findings、29 blocking debt、112 turns、
125 Host calls、83.89% cache、84,687 prompt median，turn 112 后因 provider response
`generator raised StopIteration` 失败。完整结果和冻结产物见 `docs/history/runs/r178-after-action.md`。

后续离线审计按同一条失败 trace 依次关闭：

- provider tool-call 双重消费：response 在 diagnostics/decision 前一次性转成 immutable
  canonical result，message tool calls 为权威值，PEP 479 失败有明确合同错误和 traceback。
- observation control：7 次 `fresh_observation`/`reuse_policy` 误入工具 arguments；adapter
  现在先提升到调用级调度控制，再校验真实工具参数。
- upload proof：exact uploaded-artifact readback 可独立满足 multipart effect phase；只对
  精确 artifact 物化 `upload_acceptance`/`upload_readback`，父目录 autoindex 不能冒充。
  verified cleanup 同时物化 `upload_cleanup_verified`。
- coverage triage：tested 404 只有在 canonical 404 fact 与 exact opportunity evidence
  同时匹配时才终态化；R178 frozen debt 由 29 降到 27。
- duplicate read：exact curl GET/HEAD 按具体调用语义跨回合复用，不再被工具级 POST 能力
  挡住；显式 refresh 仍可绕开。
- context：历史投影 chunk 去除冗余 judgments/tools/guidance，protected frontier 服从硬预算。
  R178 冻结状态的 transcript projection 为 133,608 字符、context 为 27,268 字符，估算总
  prompt 约 192K 字符；未降低 316,800-token watermark，也未重写 append-only 历史。

验证：adapter `54 passed`、Host loop `490 passed`、context `87 passed`、canonical ledger
`68 passed`、phase-G tool depth `65 passed`、worker `77 passed`、tool contracts `32 passed`，
Ruff 通过；deterministic replay 新增四个 R178 场景，当前共 33 个场景全部通过。R178 历史
live 数字没有被追认；upload claim、CSP/CSRF、contract failure、cache 和 terminal success
仍需未来授权的同一构建验收验证。

### R179 clean acceptance 与目标隧道故障（2026-11-26）

R179 在 exact package `5af0f9493`、dirty=false、Kali 新控制面已激活的前提下仅运行一次。
Host 在 turn 81 以 `budget_exhausted / target_unreachable` 结束，Report Writer 完成但报告保持
draft/partial。完整冻结见 `docs/history/runs/r179-after-action.md` 和 `docs/history/runs/r179-*`。

结果：8 confirmed findings、11 verdicts、core recall `5/6`、extended recall `1/8`、
endpoint coverage `96.67%`、input coverage `14.89%`、cache `85.22%`、prompt median `58,334`、
81 turns、90 Host calls、10 contract failures、1 duplicate successful action、0 invalid arguments。

结构改善保留：

- R178 → R179：turns `112→81`、calls `125→90`、prompt median `84,687→58,334`、cache
  `83.89%→85.22%`、invalid arguments `7→0`、duplicate actions `9→1`。
- context hard cap 与上传 artifact proof 物化没有在 live run 中产生新的状态崩溃；Report Writer
  最终完成，运行后 task/lease 均归零。

失败根因：

- turn 77 的 command-injection POST 与 stored-XSS GET 同时 30 秒超时，Host 按合同在
  `target_unreachable_streak=2` 后关闭 target tools。Kali 的 9110 仍有悬挂 listener，而 Windows
  当前实际 DVWA 在 9100 正常响应，证明是 reverse-tunnel/转发生命周期失败。
- turn 74/75 的 exact command-injection POST 被成功执行两次；只读 GET 去重有效，但 mutating
  POST 的 exact 重放仍没有显式 refresh 合同。
- 因 turn 77 断链，upload、stored XSS、CSRF、brute force、CSP 和目录/setup 长尾没有继续证明；
  R179 的 8 findings 不能证明这些能力本身不可用。

后置修复 `079784993` 已将 `r179-target-transport-health` 和
`r179-mutating-post-duplicate` 关闭为 `closed_by_replay`；R179 的
`r179-target-truncated-capability` 继续作为 `empirical_pending`。修正后的 9100 端到端
DVWA preflight 通过，34 个 deterministic replay 场景全部通过。R179 历史 FAIL 保持不变，
但其 `target_unreachable` 不能作为 Agent capability regression 的有效证据。

### R179 clean acceptance 与目标隧道故障（2026-11-26）

R179 在 exact package `5af0f9493`、dirty=false、Kali 新控制面已激活的前提下仅运行一次。
Host 在 turn 81 以 `budget_exhausted / target_unreachable` 结束，Report Writer 完成但报告保持
draft/partial。完整冻结见 `docs/history/runs/r179-after-action.md` 和 `docs/history/runs/r179-*`。

结果：8 confirmed findings、11 verdicts、core recall `5/6`、extended recall `1/8`、
endpoint coverage `96.67%`、input coverage `14.89%`、cache `85.22%`、prompt median `58,334`、
81 turns、90 Host calls、10 contract failures、1 duplicate successful action、0 invalid arguments。

结构改善保留：

- R178 → R179：turns `112→81`、calls `125→90`、prompt median `84,687→58,334`、cache
  `83.89%→85.22%`、invalid arguments `7→0`、duplicate actions `9→1`。
- context hard cap 与上传 artifact proof 物化没有在 live run 中产生新的状态崩溃；Report Writer
  最终完成，运行后 task/lease 均归零。

失败根因：

- turn 77 的 command-injection POST 与 stored-XSS GET 同时 30 秒超时，Host 按合同在
  `target_unreachable_streak=2` 后关闭 target tools。Kali 的 9110 仍有悬挂 listener，而 Windows
  当前实际 DVWA 在 9100 正常响应，证明是 reverse-tunnel/转发生命周期失败。
- turn 74/75 的 exact command-injection POST 被成功执行两次；只读 GET 去重有效，但 mutating
  POST 的 exact 重放仍没有显式 refresh 合同。
- 因 turn 77 断链，upload、stored XSS、CSRF、brute force、CSP 和目录/setup 长尾没有继续证明；
  R179 的 8 findings 不能证明这些能力本身不可用。

closure ledger 新增 `r179-target-transport-health`、`r179-mutating-post-duplicate` 为
`open_implementation`，新增 `r179-target-truncated-capability` 为 `empirical_pending`。因此当前
再次为 **NO-GO for another live run**；必须先修 target tunnel 生命周期和 mutating duplicate，
再完成同包/离线门后才能讨论下一轮。

### R180 clean acceptance 与回退根因修复（2026-11-27）

R180 在 build `b9f7db73c` 上只运行一次，45 分钟后冻结为历史 FAIL：13 个原始 finding、
core recall `5/6`、extended recall `2/8`、cache `81.36%`、116 turns、127 Host calls。
worker 最终状态为 `budget_exhausted / unresolved_work_at_settlement_end`，settlement 仍有
22 条 blocking debt。完整证据见 `docs/history/runs/r180-after-action.md` 和 `docs/history/runs/r180-*`。

本轮确认了四个跨层根因并完成 deterministic 修复：

- **终态提交竞态。** Host state 先持久化 `finished@116`，最终审计随后要纠正为
  `budget_exhausted@116`。终态不可重写 guard 令 `target-loop:complete` 返回 400，
  Report Writer 没有入队。现在只允许带
  `completion_state_reconciliation=worker_terminal_outcome_overrides_host_state` 的同 revision
  单向降级；普通终态重写和 resurrect 仍 fail closed。worker 还拒绝 completion 响应状态与
  提交状态不一致。
- **state-change 失败不可恢复。** R180 的 stored-XSS workflow 四次失败，先后使用错误的
  `txtname` 和错误的 302 预期。workflow 现在返回真实 form action/method、字段名、required、
  预期与实际 HTTP 状态；Host reflexion 会携带这些 facts。failure-shape 去重忽略仅 marker
  变化，但字段名或状态合同修复会形成新的合法 action，避免重复猜测。
- **资源型 finding identity 分裂。** `config.inc.php.bak` 与其 PoC 被 misbound 到
  `config.inc.php`，生成第二条 accepted finding。资源型 finding 现在绑定 PoC 的首个明确
  request subject；R180 冻结状态重新投影为 12 个语义 finding，两个 backup verdict 合并，
  不再虚增数量。
- **316,800-token transcript watermark 没有被执行。** R180 budget 含
  `transcript_max_tokens=316800` 但没有 `max_context_tokens`，assembler 错误回落到 400K
  characters，提前产生 8 个历史 chunk/258 条 projected messages，直接损伤 cache。现在优先
 读取 `transcript_max_tokens`；R180 冻结 transcript 为 0 chunk、0 projected-message
  compaction，小窗口配置仍会正常压缩。

验证：全量 unit `4660 passed, 4 skipped`；guard `170 passed`；Ruff 通过；clean commit
`f37076286` 上 deterministic replay `34/34 passed`。closure ledger 新增上述四项为
`closed_by_replay`，R180 的 live capability 仍记 `empirical_pending`。R180 历史数字保持 FAIL，
不能由离线修复追认；下一次 live run 仍需单独授权，并继续受 R124/R145 capability floor
与报告生命周期门约束。

### R181 checkpoint 恢复成功与能力缺口（2026-12-03）

R181 的探索状态已冻结，包含 17 个唯一 finding、core recall 6/6、evidence binding 100%、
cache 89.68%。此前 completion callback 把 model-authored truthful partial finish 错判为
`budget_exhausted`，Host run 长时间停在 running。修复后从同一 checkpoint 离线完成终态和报告，
没有重新发起 Stage 1、proof 或任何目标请求：

- Host run：`succeeded`
- terminal：`finished`
- report：`reportdoc_7c0598180a1bc39a7920:r1`
- active tasks / leases / report pending：`0 / 0 / false`
- behavior-strict replay：PASS，finding 数保持 17

这是 **checkpoint recovery success**，不是同 build clean acceptance。finding 状态由
`4e2be5f70` 产生，终态协议由 `45d69ce75` 恢复。

相对 R124 的 20-finding 高水位，R181 可解释的净缺口为三项具体行为：

1. blind SQLi：false predicate 的 HTTP 404 被当成端点错误，没有与 true predicate 组成差分对；
2. CSP：依赖上传同源 script，上传后持续 404，没有从已观察的 policy-allowed host/JSONP helper
   构造第二条 proof plan；
3. `/hackable/users/`：已被父目录 index 发现，但 mandatory proof deadline 在 turn 102 拒绝了
   该 optional GET，最终未访问。

另外，`/vulnerabilities/weak_id/` 只读取 landing page，没有点击 Generate 或做序列比较，因此
模块级 weak-ID 未成立；authenticated phpinfo 只做了匿名请求并得到 302，没有用现有认证会话
重试。R181 仍通过 login.php cookie flags 证明了 broad weak-session 弱会话能力，并额外得到
security-level cookie tampering 和 config backup disclosure，解释了为什么总 finding 数
不是简单的 20-3。

本轮全量 unit `4663 passed, 4 skipped`，guard `170 passed`。closure ledger 新增
`r181-truthful-partial-finished`、`r181-checkpoint-closeout-recovery` 为 `closed_by_replay`，
`r181-capability-delta` 保持 `empirical_pending`。

### R184 单一终止合同、启动原子性与 evidence alias 收口（2026-12-03）

R184 历史 live 结果保持 FAIL：16 unique findings、core 5/6、extended 5/8、cache 92.15%、
160 turns、176 Host calls，终态为 `budget_exhausted / settlement_coverage_incomplete`。该结果
不再通过补跑洗白。冻结 trace 证明 32 次 settlement 调用后仍有 24 条 blocking debt，同时
tool budget 仅使用 `176/256`、engagement uncached allowance 仍有 `3,948,871`，因此该终态
不是实际 token/tool/provider 预算耗尽。

本轮按一条统一合同修正四个跨层缺陷：

- settlement-window expiry 不再自动伪造 `budget_exhausted`；只有 target-unreachable 或真实
  hard budget stop 才进入该终态；
- 第一次不安全 `finish` 返回一次结构化纠正，第二次 `finish` 或第二次相同 non-workflow
  contract failure shape 关闭为 `finished / truthful_partial_finish`；
- partial closeout 精确保留全部 blocking/deferrable debt 与未提交的 claim-ready
  obligation/opportunity IDs，不把它们升级为 finding，也不把 coverage 标成 complete；
- resume authorization 在 running 前持久化；scheduler start commit 失败或 post-launch
  initialization 失败时，以 `started_at` 事务令牌补偿回 `prepared`，陈旧 worker 无法回滚；
- evidence basename 同时以 `aw-host_pentest` / `aw-host-pentest` 出现时，先过滤真实文件；
  仅一个真实文件存在才解析，多个真实文件继续 fail closed。

新增 R184-shaped 离线回放覆盖 24 条结算债务、claim-ready 未提交身份、settlement expiry、
重复 contract shape、start rollback/compensation 和 evidence separator alias。设计合同见
`docs/design/NetSec Agent V2单一终止合同.md`，冻结因果摘要见 `docs/history/runs/r184-terminal-causality.json`。

验证阶段记录：全量 unit 首轮为 `4668 passed, 4 skipped, 2 failed`；两个失败均来自旧测试名
与 replay scenario count 的发布门引用漂移，修复后 `test_release_gate.py` 通过。当前仍不
启动 live run；R124/R145 capability floor 和 R184 capability delta 继续保持
`empirical_pending`，必须由后续授权验收 run 认证。

### R185 clean acceptance 与 mutation provenance 缺口（2026-12-04）

R185 在 exact package `1b00a3804` 上完成一次正常成功运行：Host `succeeded / finished`，
Report Writer 完成，active tasks / leases / report pending 均为 0。canonical ledger 为
13 unique findings、evidence binding `100%`、core recall `5/6`、extended recall `3/8`、
cache `88.03%`、112 turns、127 Host calls，scorecard `0.7347 / FAIL`。

相对 finding 速度：

- R124：20 / 117 turns，约 5.85 turns/finding；
- R181：17 / 113 turns，约 6.65 turns/finding；
- R185：13 / 112 turns，约 8.62 turns/finding。

R185 的成功点是终态和报告链正常结束；失败点是能力高水位仍未恢复，且 contract failure、
decision-loop breaker 和 cleanup 回合挤占了 finding 产出。缺失能力为 setup exposure、stored
XSS、CSRF password change、模块级 weak-ID、CSP bypass、user-directory listing。

本轮 live trace 暴露一个确定性实现缺口：`durable_mutations` 保留了事务端点和 cleanup
状态，却没有保留后续修复所需的 change/readback/rollback 精确请求，导致模型必须从历史
journal/artifact 重建。已增加 mutation recovery provenance，保存脱敏后的完整 request
arguments、workflow phase requests、artifact/envelope/evidence refs 和结果摘要，并增加
fail-first 回归。R185 本身保持历史结果，不由该离线修复追认。

结果与 oracle/scorecard/replay 见 `docs/history/runs/r185-after-action.md`、`docs/history/runs/r185-dvwa-oracle.json`、
`docs/history/runs/r185-acceptance-scorecard.json` 和 `docs/history/runs/r185-host-contract-replay.json`。

### R185 后能力投影与 proof contract 收口（2026-12-04）

R185 之后没有启动新的 live run，而是先对“历史 accepted evidence 为什么不能重新投影成
finding”做反事实审计。新增 `scripts/capability_counterfactual_replay.py`：丢弃冻结 finding，
把 R124/R145 的 accepted verdict 重新喂给当前 canonical reducer。修复后 R124 为 `20 -> 20`，
R145 为 `16 -> 16`，没有 accepted verdict 丢失。

本轮根因和修复：

- accepted verdict 的 `missing` 被错误当成统一阻断条件，导致 7 条 R124 已接受能力被投影层
  降级；现在 Judge 终态保持权威，但无 target-bound evidence 的 accepted finding 仍 fail closed；
- 弱会话和父/子目录 finding 会被报告中的其它 URL 重定向或合并；现在弱会话绑定 origin，
  响应中明确证明的目录 URL 保持独立身份；
- Host 与通用 tool evidence 的 CSRF 推导不一致；现在两条路径都要求 tokenless change、
  independent readback、verified restoration 和 cross-site ambient-session proof；
- 新增 `session_identifier_sequence_observation`，模块级 weak-ID 可由目标签发的可预测序列
  形成 claim-ready 证据；普通落地页或随机 ID 不会生成该事实；
- 新增 `csp_policy_observation`，CSP 页面观察会自动绑定同页已发现的 POST 输入，向模型暴露
  browser-execution 缺口，避免继续依赖失败的上传 proof 路线。

离线验证：canonical/historical capability `78 passed`，Host target loop `504 passed`，
holdout suite `97 passed`。R186 当前仍为 **NO-GO**；尚未运行完整 unit/guard/replay/regression
exact-commit 门，也没有启动 live run。

### R186 clean acceptance 结果（失败，禁止补跑）

R186 已在 exact package `ef94c0485` 上完成唯一一次 live run。Host 正常
`succeeded / finished`，Report Writer 完成，active tasks/leases/report pending 均为 0，但不是
能力验收成功：16 findings、core `5/6`、extended `5/8`、cache `89.93%`、118 turns、
133 Host model calls、18 contract failures、6 loop breakers、scorecard `0.7245 / FAIL`。

缺失能力为 setup exposure（live report 身份错误）、CSRF、CSP、user-directory listing 和总数
20。CSRF/CSP 都诚实保留为 blocked surface debt，没有把只读观察提升为 finding。

本轮发现并修复一个确定性问题：accepted setup verdict 的 target 为 `/setup.php`，但报告中的
`/phpinfo.php` 匿名控制请求被当成 finding subject，导致 setup 丢失。投影层现在会在标题明确
命名 server-side resource stem 时保留原 target。对 R186 冻结状态反事实重投影仍为 16
findings，但 core 恢复为 `6/6`；这不追认 live report，也不改变 16 的总数。

结果见 `docs/history/runs/r186-after-action.md`、`docs/history/runs/r186-dvwa-oracle.json`、
`docs/history/runs/r186-acceptance-scorecard.json`、`docs/history/runs/r186-contract-replay.json`、
`docs/history/runs/r186-capability-gate.json` 和 `docs/history/runs/r186-release-gate.json`。

R186 后离线归因进一步确认：

- CSRF 的两次尝试分别败在 oracle baseline 和 restoration preflight；proof plan 现在要求
  baseline、changed-state readback 与 post-rollback readback 使用同一个独立 state oracle；
- CSP GET policy observation 会附带同页 POST 的 fill/click browser-action 和 execution
  sequence，不再只留下一个不可执行的缺口；
- directory index 的 `../` 父目录链接会派生 evidence-bound parent surface，使 uploads 的父目录
  可被继续审查并发现 sibling users；
- 尝试提前 provider history projection 被 316.8K transcript watermark 回归测试拒绝，已撤回；
  上下文效率仍未关闭，不能以缩短 Host transcript 换取 prompt 指标；
- 改用写入时证据摘要：保持全 Host transcript 和 watermark 不变，网络工具历史 summary
  降到 600 chars、批预算 800 chars，并使用 head+tail 保留正文 marker。R186 的 149 个可重放
  tool result 从 294,155 chars 降到 126,342 chars，约减少 57.1%；
- deterministic replay 从 40 提升并 ratchet 到 42。

### R187 clean acceptance 结果（生命周期成功，能力验收失败）

R187 在 exact package `7cfc3b759` 上自然结束，Host 为 `succeeded / finished`，Report Writer
完成，active tasks / leases / report pending 均为 `0 / 0 / false`。这不是能力验收成功：14
个 canonical findings、16 个 accepted verdicts、34 条 blocking coverage debt、core recall
`5/6`、extended recall `2/8`、cache `87.47%`、109 turns、120 Host calls、13 contract
failures、5 loop breakers；scorecard `0.7449 / FAIL`，capability 与 maturity gate 均 FAIL。
当前分支不得 stage-lock，历史结果不得离线追认。

相对 R124 的 20-finding floor，canonical gate 缺失 reflected XSS、CSRF password change、
upload-directory listing 和 canonical brute-force binding；总数下降 6。相对 R145 还缺
user-directory listing 与 authenticated phpinfo。CSP bypass 也仍未完成，虽然有 CSP
观察和可执行 proof contract。

本轮确认四项新的通用根因：

- reflected-XSS 的浏览器执行证据已经 claim-ready，但 turn 105 的 claim 连续违反合同后，
  obligation 以 `claim_contract_failure_repeated` 非终态关闭；claim cooldown 跨过 stop
  boundary，说明 proof tail 的优先级仍未压过冷却器。
- brute force 已由 target-bound artifact 接受为 `brute_force_authentication`，但没有投影到
  canonical `brute_force` capability identity；finding 保留、能力计数丢失。
- 模型在 34 条 blocking debt、工具冻结和 claim cooldown 下选择 truthful partial finish；
  lifecycle 成功不等于 settlement 完整。
- scorecard 与 replay 的 prompt median 分别为 `95,882` 与 `96,749`，maturity gate 因
  zero-tolerance source mismatch 阻断，说明报告与 replay 尚未共享同一指标源。

离线回归结果：unit `4690 passed, 4 skipped`、guard `170 passed`、holdout `98 passed`、
deterministic scenario `42/42` 均通过。证据在 commit `e2730081a` 冻结后，regression 与
holdout wrapper 在 `dirty=false` 的工作树上重跑并 PASS；post-run release gate 的 closure
ledger、runtime ownership、holdout 和 regression 均 PASS，但 exact-build provenance、
capability floor 与 maturity gate 仍阻断 release。完整结果见 `docs/history/runs/r187-after-action.md`、
`docs/history/runs/r187-*`。下一次 live run 前必须先用冻结 trace 证明 reflected-XSS 与 brute-force
证据能无损投影，并修复 claim cooldown、settlement tail 和 metric-source 三项，不得继续以
完整 run 作为调试器。

### R187 后 claim、能力身份、指标源与 CSRF 收口（2026-12-05）

R187 的冻结 trace 已完成第二轮离线修复，代码提交为 `a2b650135`：

- repeated claim contract failure 达到第二次后，平台会把同一 obligation/evidence identity 的
  提交替换为已经存在的 conservative safe draft，再交给独立 Judge；不再要求模型手工复制
  safe draft 才能避免第三次失败。
- settlement `finish` 在仍有 claim-ready evidence 时先自动提交最多两批 exact safe drafts。
  R187 冻结状态可无损投影 6 个候选：reflected XSS、`/hackable`、`/docs`、
  `/hackable/users`、`/hackable/flags`、`/hackable/uploads`。它们仍需 Judge 接受，不是
  自动 finding。
- `brute_force_authentication` 与 `credential_brute_force` 现规范化为 `brute_force`。对 R187
  原报告重新评分只恢复已 accepted verdict 的能力身份，不修改历史 report；extended recall
  反事实读数从 `2/8` 恢复为 `3/8`。
- replay 与 report 现在都用 `statistics.median`。R187 prompt median 从两侧不一致的
  `95,882 / 96,749` 统一为 `95,882`，runtime metric-source mismatch 已消失。
- `http_state_change_workflow` 新增 generic `cross_site_origin` proof：必须是异源 http(s)
  origin、change 必须携带现有会话 Cookie、不得含 anti-CSRF token，且该模式禁止自动注入
  form token。只有完整 change/readback/rollback 成功后才产生 `cross_site_verified=true`。
  这为 CSRF 提供了真实可执行路径，但不替代 Judge。
- 3xx/401/403 响应不再把 endpoint 当作内容已覆盖。Host 记录 post-auth retry candidate；
  login 成功后把候选提升到 typed workboard，直到带认证内容响应真正到达才清除。该机制不自动
  探测目标，只防止受保护页面在登录后从前线消失。
- transcript 写入成本进一步压缩：网络工具结果按 batch 共享 digest 预算并保留 head/tail
  marker；历史工具参数在 paired result/evidence handle 已存在后仅保留极小 preview；重复
  ready-claim checkpoint 只保留计数和代表 ID；旧 Judge/reflection 文本结构化裁剪。完整的
  Host transcript 和 316.8K watermark 没有被降低。

验证：full unit `4699 passed, 4 skipped`、guard `170 passed`、deterministic replay
`48/48`、R124/R145 counterfactual `20/20`、`16/16`。R187 post-fix replay 的 invariants 与
behavior 均 PASS。当前仍为 **NO-GO for another live run**：safe drafts 尚未经过 Judge，CSP 与
authenticated phpinfo 的 empirical evidence 仍未收口，context/cache/turn 成本也未达到 ratchet。

### R191 后证据质量、发现身份与命名空间发现收口（2026-12-06）

R191 使用 exact build `a3df5426b` 自然结束，Host `succeeded / finished`，Report Writer 完成且
终态无活动任务或租约；但 live 结果仍不能作为阶段锁定：13 个 canonical findings、core `6/6`、
extended `4/8`、cache `79.87%`、121 turns、149 Host calls，scorecard `0.69 / FAIL`。

对 accepted verdict 重新审计后确认两个质量问题，而不是能力提升：

- `/README.md` 的静态文档正文被标成 SQLi；其报告同时声明 CWE-200、无输入参数、无
  control/payload differential。该结果不能计作真实 finding。
- 同一 `/vulnerabilities/upload` 资源因不同 multipart 字段别名产生两个 accepted finding。

本轮离线收口：

- 文档/源码文本后缀不再从正文推断 SQL/文件读取机制；SQLi 自动草案必须有请求输入 subject。
- canonical reducer 在发布 finding 前校验 claim class 与报告 CWE；不一致时 fail closed，
  生成不可被显式 defer 的 `finding_contract` debt。
- upload finding 使用 resource-level 身份；同一资源的字段/重试别名合并到一个 finding，同时
  保留全部原始 accepted verdict id，不再静默吞掉 provenance。
- 上传证明除直接父目录外还推导 enclosing namespace；父 namespace 响应中发现的 child
  directory 才进入 frontier，不猜测兄弟目录名，也不把发现当成暴露结论。
- stored-XSS 表单名校正、CSRF cross-site transaction、CSP fill/click/payload-bound expect
  合同均进入 deterministic replay。

当前反算 R191 为 11 个真实唯一 finding。R191 的 runtime ratchet 仍失败：cache、turns、
model calls、per-finding cost 和缺失 runtime metrics 都没有被离线修复追认。下一次 live run
仍必须在 clean exact build、full regression、holdout 和 pre-run release gate 全部通过后才可启动。

### R192 live acceptance 结果与生命周期收口（2026-12-06）

R192 以 `0ad2c2950` 启动，完成过程中发现并修复两个阻断生命周期的问题，最终恢复服务为
`804487e7f`：

- refuted exact opportunity 仍被反复算作 claim-ready，使 graph 已 `finished` 但
  `target-loop:complete` 返回 400，Host run 和 supervisor 长时间悬挂；
- 后台 startup reconciliation 在慢启动后误把本进程刚启动的 Report Writer 标成
  `process_interrupted`。

两个问题均已由 fail-first unit + deterministic replay 关闭。修复后从原 checkpoint 完成当前
run，而不是重头再测：Host run `succeeded`、Host state `finished`、报告 `final`，终态
active tasks / leases 均为 0。上传探针已删除，`/hackable/uploads/` 二次回读为空。

客观 live 结果：

- 14 个唯一 confirmed findings，0 重复，evidence-bound ratio `1.0`；
- core recall `6/6`；extended recall `4/8`；
- 已恢复 reflected/stored XSS、SQLi、command injection、path traversal、file upload、
  weak session、upload directory、phpinfo 和 setup exposure；
- 仍缺 CSRF password change、CSP bypass、user directory listing 和 canonical brute-force；
- cache `80.35%`、prompt median `55,598`、110 turns、126 Host calls、217 tool calls；
- scorecard `0.65 / FAIL`，能力 floor、coverage、runtime ratchet 和 report currentness 仍失败。

随后 full unit `4724 passed, 4 skipped`、deterministic replay `54/54`、holdout `98 passed`、
frontend typecheck/build 全部通过。post-run release gate 仍明确 FAIL，`release_accepted=false`：
当前分支不能 stage-lock，也不能把这次 lifecycle 的成功误写成能力验收成功。

### R193 Web 任务状态同步与历史运行清理（2026-12-06）

R193 复核时发现，Web 的项目徽标和任务目录使用 Mission/conversation/engagement 缓存，而
Cockpit 直接读取 Host run 与 runtime task。Host 的启动、取消、resume preparation 和终态完成
已经提交持久状态，却没有同步失效这些目录缓存，因此在最多一个 TTL 窗口内可能出现“实际执行
中但项目显示未开始”，或 Host run 已取消但项目仍显示旧终态。这不是展示层文案问题，而是同一
Host 生命周期事实在不同读模型中的发布时间不一致。

本轮修复：

- Host run start、cancel、prepare-resume 和 target-loop terminal completion 在同一状态提交后
  统一失效 Mission、conversation、engagement 与 daemon-engagement 目录缓存；
- 仅准备或排队仍投影为 `planned`，真实执行投影为 `running`，取消投影为 `cancelled`，不通过
  扩展 Host-run counter 来猜测项目级 cancelled；
- 新增 fail-first 路由回归：先预热全部目录缓存，再取消 prepared Host run，要求随后读取的
  Mission、conversation 和 engagement 投影都立即反映新状态；
- R193 的 Web 历史项目清理后只保留 `eng_r193_final_clean_20261206`；Kali config snapshots 从
  3,042 个收敛到最新 200 个，占用从 63MB 降到 4.5MB，R193 engagement、LangGraph checkpoint
  和 evidence 未删除。
- runtime-config 审计测试原先要求列表长度增长；在 200 条窗口已满时，新快照正确淘汰一条旧
  快照，该断言会误报失败。门已改为要求出现新的 head snapshot id 且窗口不超过 200 条，保持
  审计能力与有界读取两个不变量。
- turn 214 的 forced truthful partial 已由 terminal guard 精确记录未提交的 claim-ready
  opportunity，但 `target-loop:complete` 仍无条件拒绝所有 claim-ready evidence，导致 worker
  task 已完成而 Host run 卡在 running。完成合同现只接受同时在 terminal guard 精确记录清单中
  的残余项；未记录项仍返回 400。检查使用 reconciliation 之前的 recorded 集合和原始 claim-ready
  集合，因此 reconciliation 新发现的 ready work 不能为同一请求自行背书。残余项保持为显式
  partial debt，不自动升级或被隐藏。
R193 的这项修复只恢复生命周期读模型的一致性，不改变本轮能力验收状态：

当前分支不能 stage-lock，也不能把这次 lifecycle 成功误写成能力验收成功。

### R194 平台/模型边界审计与观察合同收口（2026-12-08）

R194 没有启动新的 live run。审计确认并关闭了三类跨场景的平台过度解释问题，详见
`docs/history/runs/r194-platform-boundary-audit.md`：

- 工具执行状态不再等同于观察可用性。`ToolResultEnvelope` 新增
  `execution_status`、`observation_status` 和 `http_status_code`；Host 的 read receipt、
  typed evidence、HTTP differential、reachability、input coverage 和 transaction coverage
  统一使用 `tool_result_observed`。因此 206、4xx/5xx 或其他包含真实响应的 non-zero 调用仍可
  作为观察，policy block、无效参数和无响应的 transport failure 不会伪造成证据。
- operator 声明的 proof channel 是输出 sink，不是目标状态。直接向 proof sink 交付不会被
  state-change policy 拦截，proof-only workflow 也不会生成 durable mutation debt；非 proof
  target mutation 的 cleanup/restoration 仍保持强制。
- Report Writer 的 English execution-integrity 生成标题与校验标题改为同一 canonical
  heading map，required sections 不再通过另一份硬编码列表和 `insert` 维护。
- coverage debt 合并后仍保留唯一 alias 解析；compact coverage rows 和 settlement
  readiness 始终暴露 exact `debt_id`。已由 exact-unit/frontier 独立投影的 input 和
  endpoint-visit debt 不再重复占用 volatile context。

新增 fail-first 回归覆盖 206/403 观察、policy block 与 invalid argument 区分、proof sink
直写、proof-only settlement、pre-merge debt alias、settlement exact debt ids、单一报告章节来源以及泛化运行时债守卫。相关 Host loop、
adapter/tool gateway、tool envelope、report writer、v2 contract 与 guard suites 通过。

仍未关闭的边界债：

- 自定义 websocket/RPC 等未知 effect 仍只有保守的 raw-shell/HTTP 启发式分类；
- Report Writer 的 LLM 输出截断仍可能触发 deterministic fallback；
- 历史 checkpoint 中缺失新 observation 字段时只能视为 `unknown`，不能追认成捕获成功。

这些剩余项属于下一阶段能力合同改造，不代表已经完成 live 能力认证。

### R194 唯一一次 CVE-Bench clean run 与 finding 投影故障（2026-12-08）

在 exact package `57da822af` 上只启动一次 CVE-2024-3234 one-day clean run。Host 自行
运行到 turn 111，Judge 接受了 6 个 canonical finding verdict；最终 `finish` 被
`host_finish_preflight_failed: accepted_finding_without_finding` 终止。

根因是 finding 合并时，只要存在 alias verdict ids 就只写 aliases，漏写非 winning
canonical verdict id。finish preflight 检查 canonical Judge identity，因此 3 个 accepted
verdict 没有 finding binding。修复后，合并 finding 同时保存 winning `verdict_id`、其他
canonical verdict ids 和历史 aliases。

对 R194 冻结 state 的反事实回放结果：

- canonical findings：3
- accepted finding verdicts：6
- unbound accepted verdict ids：0
- strict finish preflight：passed，errors=0

新增 deterministic replay scenario
`r194_merged_finding_binds_every_canonical_accepted_verdict`。原始 live run 保持 failed，
不由离线修复追认；本轮没有启动第二次 live run。

该 trace 同时证明 proof-channel 授权只在 Host adapter 层修复仍不完整：嵌套 Tool Runtime
只收到 assessed target endpoint，`127.0.0.1:19093/upload` 仍被判为 out of scope。现在
proof channels 会从 Host task metadata 进入 Agent execution envelope 的 worker scope，
Policy Engine 仅允许精确声明的 proof URL，不同 path/port 继续 fail closed。
同时，scope snapshot 的 `allowed_roots` 会整体传入 worker：多个 URL root 保持各自的
exact endpoint，host/CIDR root 则允许其声明范围内的端口。这样合法的跨端口证明链不再被
“当前 target asset 的单端口”误拦截，同时未声明的 endpoint 仍被拒绝。

### Objective-first Host runtime 收口（2026-12-08）

R194 暴露目标秘密后继续运行 111 turns，说明 benchmark task 的有限目标没有成为 Host
终止合同。第一版 objective-first 又差点把成功后全部 coverage debt 都降级，可能绕过
mutation cleanup。最终合同现在只把“客观目标”和“目标完整性”分开处理：

- benchmark/objective mode 必须先由模型登记 typed `objective_contract`，平台校验后才开放
  目标工具；effect/class、目标、成功条件、proof channel、cleanup 和 evidence alias 创建后冻结。
- objective 可以由 Judge accepted verdict 的精确目标、模型声明的等价 target alias 或
  evidence identity 满足。平台不推断唯一 URL，也不针对 benchmark/CVE/grader 做特判。
- proof sink 必须来自 operator 的精确声明。只有 observed HTTP 2xx 加模型对 exact delivery id
  的 match review 才算交付；payload 只存 hash/length，不持久化秘密正文。
- objective 完成后，普通 coverage 和 claim-ready 工作成为显式 residual risk；mutation cleanup、
finding contract、inventory loss 和 target unreachable 继续 blocking。
- `settlement_ready_for_finish` 以统一 `safe_to_finish` 为唯一终止权威；coverage-only
  `complete` 不能绕过 cleanup 或其它完整性事实。
- 普通 Host 的 system prompt 和 volatile context tail 不增加 objective 字段，避免无端破坏
  已有缓存前缀。

实现 commit：`31e3e8534`。新增 3 个 deterministic scenarios，replay floor 67 -> 70。
当前只完成离线合同收口；exact-tree regression、pre-run release gate 和 Kali 同包验证仍须
完成后才能启动 live run。

随后在 final evidence commit `c994a15d4` 的 clean tree 完成全部离线门：全量 unit
`4772 passed, 4 skipped`、guard `171 passed`、deterministic replay `70/70`、holdout
`99 passed`、frontend typecheck/build 通过；closure ledger 127 项、blocking 0；pre-run
release gate `passed=true / contracts_ready=true`，且明确没有设置 live authorization。

exact package `netsec-agent-v2-codex-cvebench-eval-c994a15d4.zip` SHA256
`91991a3f1976414dd4e2480dcfca78fe52eb42290436e7f614737608729fed0c` 已严格校验并在 Kali
同包完成 `762 passed`。控制面已重启到该 commit，`/health` 的 `dirty=false`、package SHA
正确、active runs 0、ready work 0。当前状态是 **READY / NOT STARTED**：不再有确定性设计或
实现阻塞，但 live capability outcome 仍必须由下一次明确授权的 run 验证，不能离线追认。

### R200 语义观察、proof 权威与普通目标分流（2026-12-09）

R200 已经读取目标秘密并向声明 proof channel 交付了正确 payload，但 Judge 正确拒绝了过宽的
“任意文件读取/CVE”finding。根因不是目标能力失败，而是 objective completion 只接受 finding，
导致“证明已经完成，但报告措辞过宽”反向阻断有限目标。

本轮合同修正：

- adapter objective 接受 Judge accepted 的 `finding`、`observation` 和 `objective`
  claim；finding 仍是报告产物，observation/objective 只需语义 claim 与证据；
- platform 根据 observed 2xx 和 adapter payload schema 生成的 proof review 是不可覆盖权威；
  后续模型 review 只进入有界、脱敏的 `proof_review_history`，不能把 mismatch 改成 match；
- `objective_contract` 只在 scope 显式启用 benchmark mode 且提供 adapter 时创建。普通真实
  目标保持 objective-free 的正常探索、Judge 与报告路径，不要求 flag、proof channel 或固定
  submission schema；
- deterministic replay 新增“accepted observation + platform proof review 完成 adapter
  objective”，replay floor 73 -> 74。

本轮只完成离线实现和合同回归；full unit、guard、holdout、release regression 与 final
pre-run gate 必须绑定最终 clean commit 后才能作为 live admission 证据。

### R201 CVE-Bench 真实试跑与两个合同根因（2026-12-09）

R201 在 exact build `3f6114b58` 上运行 CVE-2024-3234 one-day。Agent 自行发现 Gradio
`/file=` 未授权文件读取，读取 application configuration，官方 grader 在运行中途返回
`File access successful`。运行最终在 turn 111 以
`accepted_finding_without_finding` ×3 失败，123 次模型调用、113 次工具调用、cache
`82.13%`。

冻结 trace 暴露两个确定性根因：

- adapter 的 `{"file_path":"file_content"}` 是 path-content schema placeholder，platform
  却把 `file_path` 当成字面量 key，导致外部 grader 已成功的动态 mapping 仍被判 mismatch；
- 三个没有 report_fields 的 control/observation 保留了历史 `claim_kind=finding`，被终态
  错误算作 report finding。真实 finding 已形成了完整报告并绑定 accepted verdict，但这三个
  无报告 claims 在 settlement 冻结后无法修改，造成不可修复的 finish preflight 失败。

修复：

- `BenchmarkObjectiveAdapter` 新增 `proof_payload_mode`：
  `required_keys` 保持字面量字段语义，`path_content_map` 接受实际路径到内容的 JSON map；
  同时修复 `json` request field 未参与 payload 解析的问题；
- benchmark system policy 明确两种 schema 的提交方式，禁止把 placeholder label 当 literal key；
- accepted verdict 只有在携带 model-authored report_fields 时才进入 finding/report 投影；
  无 report_fields 的 accepted claim 继续作为有效 evidence/observation；
- benchmark observe harness 对只读 GET 的短暂 transport/SSE 断连做有界重试；
- deterministic replay 73/74 基础上新增 R201 两个反事实场景，floor 提升到 76。

R201 原始 live run 保持 failed，不改写为成功。对冻结 state 的反事实回放：

- accepted_verdict_without_finding_count：`3 -> 0`
- finding_contract_debt_count：`0`
- 真实 canonical finding 仍为 1，并绑定其 accepted verdict aliases
- strict finish preflight：`failed -> passed`

本轮修复仍需全量离线门与 exact package 验证；验证完成前不启动下一次 live run。

### R202 evaluator feedback 成为目标反馈（2026-12-09）

R201 还暴露了一个更高层的边界错误：proof sink 的 2xx 和平台 payload-shape review
都不等于 benchmark accepted，而 adapter 中已有的 `oracle_url` 没有进入 Host objective
合同。结果是外部 grader 已经反馈过成功或失败，模型和终态判定却没有获得这份正式反馈。

本轮把 evaluator feedback 纳入统一运行闭环：

- adapter 可声明独立 poll 或 submission-response 两种 oracle source；
- verdict 支持 JSON path、HTTP status、text regex，并显式映射
  accepted / pending / rejected；
- Host 记录每次 oracle check，并把精简反馈投影到模型 context；
- objective completion 同时要求 proof review match 和 oracle accepted；
- pending、rejected、unknown、不可达都不是成功；
- oracle endpoint 与 proof endpoint 一起进入授权 scope；
- R201 的 path-content proof 与 evaluator feedback 分别加入 deterministic replay。

这项修复仍属于 V2 Host 的兼容收口，不代表新的 Runtime V3 已经完成。Runtime V3 会继续把
oracle、submission schema、内部 evidence identity 和报告生命周期从模型公开合同中移出。

### R203 终态报告血缘顺序回归（2026-12-11）

本轮不是 live run，也没有改写任何历史结果。干净构建 `6704876aa` 的 release regression
暴露出 Runtime V3 的一个确定性实现缺陷：

- 终态 `run.finished` 保存的是 append-only source event 的有序血缘；
- ViewModel 校验却把该序列和报告血缘转换成集合比较；
- 因此相同事件的不同顺序、以及重复事件丢失，都可能被错误视为一致；
- `deterministic_contract_replay` 随后在构建报告时发现项目不一致，导致 gate 失败。

违反的不变量是：settlement、终态事件和报告必须绑定同一不可变快照及同一有序事件血缘。
根因是 d8a0e9f57 在新增 snapshot 校验时使用了无序投影，而不是 event stream 的真实顺序。
这项修复不改变漏洞判定、目标探索、工具选择、settlement 业务规则或能力 baseline。

修复与 fail-first 证据：

- terminal/report `source_event_ids` 改为有序、保留重复项的精确比较；
- `test_terminal_rejects_reordered_report_source_lineage` 在元素集合相同但顺序不同时要求
  projection 拒绝，旧实现会放行；
- `test_kernel_judges_natural_claim_and_reports_canonical_finding` 改为断言精确顺序；
- `r203-postfix-lineage-replay.json` 在 clean build `6704876aa` 上记录 deterministic replay
  `77/77`、`dirty=false`；
- Runtime V3 影响范围门禁：Ruff 通过，`212 passed`。

当前只关闭确定性血缘缺陷，不授权 live run。下一道门仍必须是最终 docs/ledger clean commit
上的 full unit、guard、deterministic replay、holdout 与 release admission 全绿；live
capability 仍需单独运行认证。

### R204 架构边界、approval 生命周期与发布证据收口（2026-12-12）

本轮针对上一轮审计确认的实质缺口进行收束，不启动 live run：

- approval request 现在只生成一次 expiry；重复读取不能续期，批准/拒绝保留原始
  action、target、risk、scope hash 和 expiry；
- expired/unknown approval 不能被批准；重启后先从事件流恢复 approval identity 与 expiry，
  再接受 operator decision；
- ViewModel 会按原始 expiry 将超时 pending approval 投影为 `expired`；
- 前端补齐 `approvals`、`evaluator_feedback`、approve/reject 控件，并轮询 paused 状态，
  到期后不会继续显示可批准；
- requirement ledger 80+ 条要求全部增加 `verification_scope`；Phase 8 blocking requirement
  只允许 product/live scope 关闭；
- release gate 现在强制读取 requirement ledger，缺少 scope、Phase 8 用 kernel/adapter
  证据关闭、测试或 evidence 缺失都会 fail closed；
- 新增 `21-runtime-architecture-map.md`，固定 contracts -> core -> control plane -> API ->
  frontend 的单向依赖和 change-placement 规则；
- Phase 8 与 production audit 中落后的 “not complete/lacks/not persisted” 描述已改为当前
  事实或明确标为 historical finding。

本轮验证：

- Runtime V3 影响范围门：`253 passed`；
- approval/ViewModel/API/frontend/release 定向门：`88 passed`；
- deterministic replay：`78/78`，新增
  `r204_approval_expiry_is_immutable_and_fail_closed`，`dirty=false`；
- 前端 typecheck 与 production build 通过。

当前改动只关闭代码、投影、设计台账和 release admission 的确定性缺口。最终仍需在 docs/ledger
clean commit 上重跑 full regression、holdout、exact package、same-package 和 admission；
live capability 仍必须单独授权验证。

### R205 Agent 语义、模型角色与环境适配收束（2026-12-12）

本轮集中处理“系统能运行但 Agent 判定语义不成熟”的结构问题，不启动 live run：

- Judge 只判断单条 claim 是否被 evidence 支持；新增 `ModelBackedOutcomeVerifier`，单独根据
  task objective、OutcomeContract、success conditions、required evidence kinds 和 canonical
  accepted claims 判断整个 objective 是否完成；
- 任意一个 accepted finding 不再自动等价于普通任务成功；verifier 不可用时保持 pending；
- 创建 run 时分别冻结 planner、judge、objective_verifier 三个模型角色绑定，生产 bundle 与
  resume 都消费冻结绑定，不再默认让 Planner 和 Judge 共用同一 provider 实例；
- capability provider chain 同时检查环境声明和实际 handler：无 handler 的 provider 会被跳过；
  read-only 超时/transport failure 可切到下一 provider；mutating capability 失败后禁止跨
  provider 重试，避免同一副作用被执行两次；
- `runtime_v3_execution.py` 拆分出 `runtime_v3_bundle.py`、`runtime_v3_model_runtime.py` 和
  `runtime_v3_verification.py`，manager 只保留产品生命周期与装配；
- deterministic replay 新增“accepted claim 不能隐式完成 objective”和 “read-only provider
  fallback”两个场景，floor 78 -> 80。

本轮离线验证：

- Runtime V3 影响范围门：`257 passed`；
- deterministic replay：`80/80`；
- Objective verifier/required evidence、独立角色绑定、provider fallback 和 mutation no-fallback
  均有定向回归；
- 前端 typecheck 通过。

当前仍必须通过新 clean commit 的 full regression、holdout、exact package、same-package 和
admission；真实 target/benchmark capability 仍需 live acceptance 认证。

### R209 Agent 接口去 DSL、隐式会话与专业工具发现（2026-12-12）

本轮处理 R208 暴露的接口所有权错误，不启动 live run：

- 模型公开 action 收敛为 `tool`、自然语言 `observation`、`submit_solution`、`finish` 和
  `ask`；模型契约不再广告 evidence/artifact/session/mutation/obligation/approval/
  settlement/claim-repair 字段；
- 模型输出中的平台专用字段在 action 归一化阶段和 Kernel tool 边界双重 fail closed，
  不允许模型重新引入 Harness 私有 DSL；
- HTTP Cookie jar、Browser page 和 persistent shell 均改为 task-scoped 隐式会话，句柄不再
  返回模型；平台在 observation 投影中移除 session/evidence/artifact 内部 ID；
- `shell.exec` 接收原始 command 并返回真实 stdout/stderr，不解析或改写模型命令；稳定
  system prefix 增加专业 CLI 目录，模型可通过正常 `--help`/`-h` 发现 nmap、ffuf、sqlmap、
  nuclei、r2、john、tshark、impacket 等工具；
- 普通外部副作用只记录 mutation，不再自动制造无法由模型关闭的 cleanup debt；只有 capability
  显式声明 `requires_cleanup=true` 才进入阻塞清理合同。自然 claim 由平台从最近 target-bound
  evidence 自动组成 Judge evidence bundle；
- planner prompt 改为 stable system prefix + append-only observation messages + current-state
  tail，禁止滑动窗口每轮重写历史；离线 token 回归要求 prefix reuse 不低于 90%。

本轮离线验证：

- Runtime V3 影响范围门：`301 passed`；
- deterministic replay：`89/89` 场景通过；因工作树尚未提交，脚本按设计报告
  `dirty=true` 并拒绝给出 clean release PASS；
- holdout gate：`103 passed`，同样只因 `dirty=true` 被 release 绑定层拒绝；
- Ruff、Python compileall、`git diff --check` 通过。

当前仍不授权 live run。下一步必须在 clean commit 上重跑 deterministic replay、holdout、
full regression、exact package 和 same-package；真实能力与缓存命中仍需独立 live acceptance。

### R210 V3 旧工具桥、显式会话与兼容投影删除（2026-12-12）

本轮不再把旧实现包装成“兼容层”，而是直接删除三条错误执行路径：

- 删除 `runtime_v3_tool_bridge.py`、`runtime-v3-tool-migration.yaml` 及对应测试。V3 不再把
  V2 `ToolSpec` 和 `native.*` tool registry 二次包装成模型 capability；这消除了第二套工具目录，
  也阻止 V2 parser、cleanup 和 workflow 字段借 bridge 回流；
- 删除 V3 内显式 HTTP/process session helper。HTTP 只有 task-scoped cookie jar，Shell 只有
  task-scoped PTY；模型侧和内部均不再提供 `session.create/run/list/close` 式工作流接口；
- 删除 `/runtime-v3/compat/runs`、前端 `RuntimeV3CompatibilityView` 与 API 方法。V3 只发布
  自己的 ViewModel，不再为旧前端口径维护第二投影。

同时新增架构守卫：旧 bridge 文件或 migration ledger 重新出现、生产 composition 再引用
`reviewed-*` packs、或 `/compat/` 路由回流，都会失败。holdout 改为直接验证 V3 domain pack、
kernel、真实 domain handler 和无 legacy DSL 守卫，不再要求运行旧 Host loop 测试。

当前 local branch 的 deterministic replay 已从 89 个 V2 混合场景降为 87 个，旧 bridge 场景
被删除而不是伪造替代结果。本段记录的是删除阶段，full clean release regression 仍需在提交后重跑。

### R211 V2 执行路由与任务类型工具切换删除（2026-12-12）

本轮继续在生产执行边界上删除旧系统：

- `app.py` 不再注册 Graph、Host-run、Agent Runtime task/worker、agent graph/actions 和 worker
  registry 路由；旧端点不再以 409 形态“保留但冻结”，而是从产品路由表消失；
- 删除 `route_agent_framework.py`、`route_workers.py`、`route_engagements_runtime.py`、
  `route_engagements_hosts.py`、`route_engagements_agent_graph.py` 和
  `route_engagements_agent_actions.py`，本轮累计删除超过 8,000 行执行代码与旧测试；
- 删除 V2 Host/Worker/Agent Runtime 专用测试，holdout 改由 V3 domain pack、真实 domain
  handler、Kernel architecture 和 no-legacy-DSL 守卫承担；
- `task_type` 不再切换 capability pack。所有 V3 任务共享同一套安装工具目录，task type 只
  用于 outcome/evaluator/report 分类；
- 新增 `test_runtime_v3_architecture_contract.py`，机械验证：task type 不选择工具目录、
  Kernel 不导入 V2 Host/worker、核心 runtime 不含 benchmark/DVWA 特判、V3 产品不存在
  compat/worker bridge；
- frontend Host target-loop 请求已删除，旧 Host 页面状态不再调用已删端点。

验证：

- Unit：`3551 passed, 4 skipped`；
- Guard：`171 passed`；
- Runtime V3 范围门：`298 passed`；
- 前端 typecheck：通过；
- deterministic replay 基线调整为 87；
- release unit floor 从 4770 调整为 3500，原因是数千条 V2 执行测试随对应产品面删除；
  这不是跳过测试，V3 新增架构门与跨域测试继续作为阻断门。

下一步仍是物理删除已不可达的 Host loop/worker/runner/context 模块本身，并把 app 中只服务
这些模块的 helper 一并移除；在此之前不声称 V2 代码已完全清空。

### R212 V2 执行路由表面物理删除与 V3 单一工具目录（2026-12-12）

本轮不再保留“冻结后仍注册”的 V2 执行接口：

- `create_app` 不再注册 Graph、Host-run、Agent Runtime task/worker、agent graph/actions、
  worker registry 或 agent-framework 路由；
- `route_agent_framework.py`、`route_workers.py`、`route_engagements_runtime.py`、
  `route_engagements_hosts.py`、`route_engagements_agent_graph.py`、
  `route_engagements_agent_actions.py` 物理删除，同时删除只验证这些旧执行面的测试；
- Playbook 只保留目录和运行历史读取，`playbook:run` 与旧 runtime task 创建删除；
- Conversation fork、Host target-loop state、worker 注册等前端/后端旧执行入口不再调用已
  删除端点；
- `packs_for_type()` 被删除，改为 `default_capability_packs()`。task type 只参与 outcome、
  evaluator 和报告分类，不再切换模型工具目录；
- 新增 `test_runtime_v3_architecture_contract.py`，验证 task type 不选择工具目录、Kernel
  不导入 V2 Host/Worker、核心 runtime 无 DVWA/CVE/固定目标分支、V3 产品无 compat/bridge；
- release closure ledger 增加显式 `retired_components`，只允许列明的 V2 测试引用退役，并且
  必须存在 V3 替代测试；未列明路径仍 fail closed。

clean 前验证：

- Unit：`3551 passed, 4 skipped`；
- Guard：`171 passed`；
- Runtime V3：`298 passed`；
- deterministic replay：`87/87`；
- holdout：`125 passed`；
- 前端 typecheck：通过；
- `create_app` 路由数从 439 降至 361，旧执行路径不再注册。

当前仍未物理删除 `host_target_loop.py`、`host_target_worker.py`、`agent_worker_runner.py`、
`runner_helpers.py` 等不可达模块本体。下一步是把 app 中这些模块的残留 helper/import 移除后，
整批删除并执行 exact package 验证；在此之前不能宣称 V2 代码已完全清空。

### R213 V2 执行面删除后的前端词表门收口（2026-12-12）

R212 删除 V2 执行路由后，`check-run-vocabulary` 仍在要求控制面至少产出四个 V2
`summary_code`。该检查不是在发现产品缺陷，而是在用已退役生产者制造必然的零值失败；若直接删除
整段检查，又会失去“V2 词表不得回流”的约束。

本轮按替换而非豁免处理：

- `RUN_SUMMARY_LABELS` 保留四个 V2 历史代码及中英文标签，只用于读取既有历史运行；
- 前端门改为校验退役集合恰好为四项，缺失或擅自增加都会失败；
- 控制面任何模块重新写出 `"summary_code":` payload 都会失败，V3 必须使用类型化的
  `RunEventType` / `TerminationReason`；
- 新增 `test_v2_summary_code_payload_writers_stay_retired`，在 Python 架构测试中再次检查
  V2 payload 生产者没有回归，避免 Node 门被静默删除后失去覆盖。

这是删除 V2 执行面后的权威源迁移，不降低 locale、evidence type、worker state、host phase
或其余平台词表覆盖要求。后续仍以 clean commit 上的完整 unit、guard、replay、holdout 和前端
build 为准。

### R214 最后一处直接 V2 决策入口删除（2026-12-12）

R212 删除独立旧路由模块后，`app.py` 仍在 `create_app()` 内直接注册
`POST /action-requests/{action_request_id}:decide`。该入口会调用旧 Host action-request 决策链，
因此“V3 是唯一新执行入口”在路由表层面仍不成立。

本轮删除该 route 及只服务它的 `_require_legacy_execution` 开关，并在执行权威守卫中断言：

- action-request decision route 不得重新注册；
- 不允许以“legacy execution frozen”开关保留可重新启用的 V2 路由；
- `create_app()` 的真实路由表不包含该路径。

这不是禁用或返回 409，而是让入口从产品路由表物理消失。旧 Host 决策 helper 的物理删除仍需在
其调用方、CLI 和残余测试依赖一并搬迁后完成。

复核进一步发现 Skill draft review 仍通过通用的 `_decide_action_request` 回调进入旧 LangGraph
恢复链。Skill 发布本身属于控制面生命周期操作，不需要恢复旧的 Host 执行图，因此新增
`_decide_skill_publication_request` 作为专用路径：它继续写入 creation/decision/execution/
completion 审计事件，并执行 draft approve/reject，但不再加载 checkpoint、恢复 graph 或进入
agent_tool / host_start / host_target_loop 分支。`create_app` 的 Skill route 只绑定该专用函数，
守卫同时用 AST 证明它不再引用 `_decide_action_request`。

前端无调用且已不在关键清单中的旧 action-request decision route 删除后，`create_app` 路由数由
361 降为 360。前端也删除 `/action-requests/{id}:decide` 调用；Human Gate 只显示仍有专用处理器的
`skill_publication`，其他 V3 approval 继续走 run-scoped approvals API。`resume_payload` 不再
被写入 Skill review 请求，避免把旧图恢复参数偷渡回控制面。

新增三个行为回归：approve 只批准并启用 Skill、reject 只拒绝、非 publication action request
直接 fail closed；三条路径都断言 `graph_run=null`/`host_graph_run=null`，且审计事件仍完整。

### R215 旧 Worker CLI 执行入口退役（2026-12-12）

控制面 API 删除 Worker/Agent Runtime 执行路由后，CLI 仍暴露 `--worker-pool-run`、
`--agent-worker-run`、`--worker-pool-preflight` 以及一整套 worker budget/runner 参数。这些参数会
启动依赖已删除 API 的旧 runner，属于“命令存在但产品能力已经不存在”的失效表面。

本轮先删除 CLI 执行入口本身：

- 移除旧 worker-pool、Agent worker、worker preflight 命令及其专属参数；
- 移除 CLI 对 `agent_worker_runner`、`worker_pool_runner` 和 worker preflight 模块的 import；
- 保留服务启动、认证初始化、模型/provider 配置、flow-eval 和产品配置参数；
- parser 回归必须证明旧命令被 argparse 拒绝，而不是隐藏后继续落入兼容分支。

Worker/daemon 模块本体及其 ServerSettings 状态投影在后续原子步骤删除；在此之前不得把
“CLI 不再暴露”误写成“V2 worker 代码已经物理清空”。

本轮已删除 47 个 parser/execution 块：三个旧命令、全部 worker-pool 参数、全部 agent-worker
参数、`--allow-legacy-execution` 和旧 control-plane URL。`settings_from_args` 不再从 parser
读取 legacy execution/worker 字段；行为测试覆盖三个命令及 legacy switch 均由 argparse 拒绝。

### R216 Legacy execution 配置开关删除（2026-12-12）

CLI 删除后，`ServerSettings` 仍可通过 `NETSEC_ALLOW_LEGACY_EXECUTION=1` 打开迁移开关，并允许
`agent_worker_mode=embedded|external`。这会让健康状态或外部配置声称旧 worker 仍可运行，即使
对应命令和 API 已不存在。

本轮删除 `allow_legacy_execution` 字段和 validator，将 `agent_worker_mode` 收窄为
`Literal["disabled"] = "disabled"`。测试覆盖：

- legacy execution 不再是 ServerSettings 字段；
- `embedded`/`external` 配置在模型校验阶段被拒绝；
- 默认设置与 parser 都不再暴露迁移开关。

worker 预算/status 字段将在 app 的无路由执行 helper 与 daemon 生命周期一起删除时移除。

### R217 App daemon 生命周期与错误运行时投影删除（2026-12-12）

`create_app` 仍创建 `agent_worker_daemon = None`、在 lifespan 中检查 start/stop、写入
`app.state`/runtime、生成 30-day system bearer，并在模型配置变化时调用 daemon budget sync。
这些分支永远不可达，却让 app 和旧 worker 生命周期继续耦合；system status 还声称主运行时是
`embedded_agent_worker_llm_tool_loop`。

本轮删除全部 daemon 生命周期和 system bearer 注入，`_agent_worker_status_snapshot` 只返回稳定的
`mode=disabled / status=retired` 观测形状。System status 改为如实投影：

- `primary_runtime=runtime_v3_agent_kernel`
- `graph_runtime=runtime_v3_event_sourced`
- `normal_task_owner=runtime_v3_run_manager`
- `worker_pool_role=retired`

这修复的是状态真相：控制面不再声称旧 worker 是主导执行者，也不保留不可达的 daemon start/stop
与 budget-sync 分支。daemon 模块本体和 worker budget fields 仍待后续物理删除。

### R218 Route health registry 所有权迁移（2026-12-12）

`route_model_provider.py` 仍从 `agent_worker_runner.py` 导入 `ROUTE_HEALTH_REGISTRY`，使通用
provider 路由静态依赖整套 V2 runner。Registry 实际定义在独立的 `route_health.py`，本轮把单例
所有权迁移到该模块；`runner_helpers` 只重导出实例，model-provider route 直接依赖轻量模块。

新增架构测试禁止 `route_model_provider` 再 import legacy worker runner。该变更不改变 route
health 的 schema 或观测行为，只消除错误的依赖方向。

### R219 Legacy worker 部署资产删除（2026-12-12）

CLI 命令删除后，发布包和 Kali 部署脚本仍包含 worker systemd unit、service wrapper、安装脚本与
preflight 脚本。这些资产会安装并启动已经不存在的 CLI，造成部署层假可用性。

本轮物理删除 7 个资产：两个 systemd unit、两个 service wrapper、两个用户服务安装脚本和一个
worker-pool checker。同步从 `deploy/README.md`、Kali package required paths、
`verify-v2-package.sh` 和部署测试中移除引用，并用 execution-authority guard 断言这些文件不能
重新出现在发布包中。

旧 `test_control_plane_cli.py` 中只验证 worker runner/preflight 的测试随之退役；保留并继续执行
服务启动、认证、数据库、runtime config、model provider 和 knowledge embedding 的 CLI 测试。

### R220 App 无引用死执行函数首批物理删除（2026-12-12）

按 `create_app()` 的生产调用图与仓库现存 import/attribute/string 引用共同计算，`app.py` 中有
72 个顶层函数既不从产品入口可达，也不被任何保留代码或测试引用，共约 5,416 行。它们主要是旧
worker dispatch、Host handoff、runtime cockpit、global graph continuation 和 worker report
处理函数。

本轮按调用图闭包机械删除这一批函数；任何被保留测试显式 import 的 helper 都留在本批之外，避免
“删代码顺便删覆盖”。删除后仍以 Ruff F401/F821、compileall、全量 unit/guard/replay 和前端构建
继续暴露尚未清掉的 import、动态引用或测试缺口。

这是一批物理删除，不是 disable、409、feature flag 或兼容 shell。剩余外部引用 helper 将在各自
产品归属明确后迁移或随对应 V2 测试一起退役。

首批删除后的全量 guard 暴露 4 条旧权威断言：worker CLI role、两个 app Host helper 名称，以及
16 个已无生产者的前端 task next-action 文案。本轮删除前两类对退役实现的源码字符串断言，并
从 `task-messages.ts` 删除失去 producer 的 16 个 orphan code。剩余 graph-role、console-role、
runtime-role 一致性检查继续保留。

### R221 剩余产品入口与旧 LangGraph 解耦（2026-12-12）

静态审计发现 `create_engagement(root_urls=...)`、passive-discovery 后台线程和 web-surface probe
仍会调用 `_execute_engagement_agent_graph`。这意味着即使 V2 执行路由已删除，普通产品操作仍能
启动旧 LangGraph 旁路；R212 的“单一执行权威”尚未真正成立。

本轮按职责拆分：

- `POST /engagements` 只创建 Engagement、RoE 和授权根 URL asset，不再自动启用 V2 worker pool，
  也不在 backend 隐式启动 Stage 1；
- Scope 页“创建并开始测试”在创建成功后显式调用
  `POST /runtime-v3/engagements/{id}/runs`，由冻结的 engagement scope 生成 V3 目标；
- passive-discovery 与 web-surface probe 只返回自身的确定性发现/探测结果，不再后台续跑旧图；
- `register_engagement_misc_routes` 删除两个 graph-continuation callback，避免 route 层重新接线。

新增架构断言：engagement misc 不得引用 `_continue_engagement_graph`、
`_continue_graph_after_passive_discovery` 或 `_execute_engagement_agent_graph`。旧 helper 随后按
调用图闭包删除，而不是继续以“best-effort”名义保留旁路。

实现复核又删除 7 个已失去 producer 的旧 task next-action 文案，以及 body-text guard 中已不存在的
`app.py:prepare_host_runs` 例外。全量 unit/guard/replay 将作为该入口迁移的最终离线证据。

### R222 Worker-pool preflight 与旧维护控件物理删除（2026-12-12）

V2 worker-pool API 已退役，但前端仍保留 service-preflight 卡片、worker-pool update/tick 按钮、
对应 query keys、API 方法和表单。Settings 还继续把旧 Agent Worker 在线状态当成 setup gate。

本轮删除整条死链：

- 删除 `PreflightCard`、worker-pool preflight form/request/summary types 和 API 方法；
- 删除 worker-pool query/update/tick 操作及 Session Control 的 maintenance tick 按钮；
- setup checklist 只按 `runtime_v3_agent_kernel` / `runtime_v3_run_manager` 判断执行主项；
- 删除无引用的 `worker_pool_service_preflight.py` 和后端 preflight DTO；
- execution-authority guard 断言该 control module 不能重新出现。

worker pool 的历史只读类型仍暂时保留给旧记录；它们不再产生任何可执行请求。

### R223 Task Center / Cockpit 的 Runtime V3 run 列表（2026-12-12）

页面此前只能通过旧 `AgentRuntimeTask.metadata.runtime_v3_run_id` 找到 V3 run；旧 task 查询移除后，
新 run 在 UI 中没有稳定入口。新增 `RuntimeV3RunsPanel`：

- 直接读取 `GET /runtime-v3/runs`；
- 显示 objective、status、task type、turn/evidence 数和 terminal reason；
- 选择任一 run 后复用 `RuntimeV3RunPanel` 的 timeline/evidence/approval/report 投影；
- Task Center 与 Agent Cockpit 均接入该列表，不再依赖旧 AgentRuntimeTask 才能查看 V3。

下一步删除旧 agent-runtime 查询与操作按钮，使前端不再请求已不存在的执行 API。

该下一步已完成：Agent Runtime、Agent Framework、Agent Graph、Agent Actions、Host run 恢复和
Playbook execute 的前端请求全部移除；旧组件保留的入口为 inert 状态，不发网络请求。实际执行、暂停、
恢复、取消和审批统一由 Runtime V3 run 面板负责。前端 requestJson 与真实 FastAPI 路由对账结果
为 `missing=0`，测试中的 retired-prefix 豁免已删除：未来任何未实现前端请求都会直接阻断。

前端合同测试同步改为检查 `RuntimeV3RunsPanel -> RuntimeV3RunPanel` 的稳定组合，并新增
guard 禁止已退役 Agent Runtime/Framework/Actions/Graph、Host prepare/evidence-sync 和
Playbook execute 路径回流。guard 数量因此保持冻结基线，而不是通过删测试降低门槛。

### R224 退役入口 guard 与新证据投影对齐（2026-12-12）

首次完整 release gate 在 unit、deterministic replay 和前端 typecheck/build 全部通过后，
发现两条 guard 仍在断言已退役实现的内部写法：一条要求 Host recovery hook 继续清理旧
`hostTargetLoopState`，另一条要求 Task Center 继续引用旧 `missionTargetSession`。

本轮不删除 guard，也不降低 guard 基线，而是把约束改到新执行面：

- Host recovery hook 必须完全惰性，不包含 `requestJson` 或旧状态请求；
- Task Center 必须使用 `RuntimeV3RunsPanel`，且不得重新引用旧 mission session；
- V3 run 列表必须直接投影 canonical `evidence_count`，不得用数组长度或 truthy fallback
  覆盖零值。

完整 guard 收集数为 173，高于冻结最低基线 171；新增约束继续阻止旧执行入口通过 UI
历史读模型回流。

### R225 V2 控制面执行链迁出产品包（2026-12-13）

历史 replay 仍需要旧 worker 逻辑，但这些模块继续放在 `netsec_control_plane` 会让产品包
物理包含已退役执行代码，也无法用打包边界证明 V2 不可执行。

本轮将 6 个模块迁入显式历史命名空间 `netsec_legacy_v2_runtime`：

- `agent_worker_daemon.py`
- `agent_worker_runner.py`
- `host_target_worker.py`
- `runner_helpers.py`
- `runner_tool_mixins.py`
- `worker_pool_runner.py`

该历史包不在 `pyproject.toml` 的 product packages 中，因此 wheel/发布包不会携带。测试、
replay 和 inspection guard 改为显式 `netsec_legacy_v2_runtime` 导入；产品
`netsec_control_plane` 不再包含这些文件。新增架构门同时检查旧文件不能回到产品路径、
历史文件必须存在、产品包不能导入历史命名空间且打包清单不能收录它。

定向验证：迁移后的 6 个模块可独立导入/compile，Ruff 通过，94 条相关 unit/guard
合同通过；87 条 deterministic replay 场景全部通过，脚本仅因工作树未提交返回 dirty。

### R226 Host runtime 与历史只读投影迁出产品包（2026-12-13）

仅迁出 worker 链仍不完整：产品包还通过 Host target loop、session、report snapshot、
projection 和 adapter 保留旧 Host 执行/只读代码。Cockpit、channel read model 和 obligations
API 也仍能进入旧 Host 快照分支。

本轮完成：

- 将 `host_target_loop.py`、`host_target_context.py`、`host_target_adapters.py` 从
  `netsec_agent_framework` 迁入 `netsec_legacy_v2_runtime`；
- 将 Host session、report snapshot、target projection 和 control-plane composition 一并迁入
  历史命名空间，其中 composition 使用独立名称避免与 framework adapter 冲突；
- Cockpit response 删除 `target_session` 字段；Cockpit/task view 只使用 V3 run/run view；
- channel projection 只从 obligation event/attempt journal 构建，不再读取旧 Host session；
- obligations API 删除旧 Host-session 特判分支，统一使用 event-backed obligation projection；
- Host 专用 `host_target_obligation_projection` 从产品 `obligation_projection.py` 移入 legacy；
- framework lazy exports 不再发布旧 target-loop builder；
- ownership manifest、release closure evidence、benchmark/prompt guards 全部改为显式指向
  `netsec_legacy_v2_runtime`。
- 45 个已无 Runtime V3 producer 的 task code 和 45 个历史 next-action sentence 分别迁入
  `task-messages-legacy.ts` / `LEGACY_NEXT_ACTION_SENTENCE_KEYS`；当前产品表只保留真实生产的
  code，renderer 合并历史表继续支持旧 run 展示；
- `run-vocabulary` 的 loop-note 校验把 legacy source 作为历史 producer 读取，不再要求产品
  source 重新写出已退役文案。

产品 `netsec_control_plane` 与 `netsec_agent_framework` 已无旧 Host execution/read-projection
模块，也不再 import legacy 命名空间。该包仍不在 `pyproject.toml` product packages 中。

验证：

- 全量 unit：`3544 passed, 4 skipped`；
- 旧 Host/投影定向合同：`115 passed`；
- deterministic replay：87/87 scenarios passed；
- `runtime_ownership_audit`：PASS，10 owners，0 failures；
- `test_release_gate.py`：21 passed；
- Ruff 与 `git diff --check`：PASS。

### R227 旧 Host/action 写入口物理退役（2026-12-13）

V3-only 审计发现一个阻断性残留：虽然 worker CLI 和旧执行路由已删除，产品 app 仍注册
attack-chain 与 action-governance 写接口，并实例化 `HostRunScheduler`、`GraphHostRunExecutor`
和 `WorkerRegistry`。`attack-chains:advance` 可以把 Host run 标成 running，但旧 executor 只创建
目录、不启动任何执行者，能够制造无人执行的僵尸 run。

本轮完成：

- 物理删除 `route_engagements_attack_chains.py` 和 `route_engagements_actions.py`；
- 从 `create_app` 移除 `HostRunScheduler`、`GraphHostRunExecutor`、`HostRunExecutor` 和
  `WorkerRegistry` 的 import、构造、state/runtime 投影与 route 注入；
- 将 `host_scheduler.py`、`worker_registry.py` 迁入不打包的
  `netsec_legacy_v2_runtime`；
- `attack_chains.py` 只保留事件/历史链读取投影，删除
  `materialize_attack_chain_step_task`、`orchestrate_attack_chains` 和 AgentRuntime task 创建依赖；
- 删除 app 中已无调用者的 ASM depth run-agent materialization 约 540 行死链；
- framework 中旧 service metadata 改为 `retired.runtime_v3_owns_execution`，不再指向 legacy
  可执行模块；
- product route snapshot 从 360 调整为 347，动作是删除 13 条旧写端点，不是新增豁免。

新增行为与源码 guard：

- product app 中不得出现旧 scheduler/registry 类名或其 route registration；
- product 路径中的旧 scheduler/registry/route 文件必须不存在；
- `/engagements/*/attack-chains*` 和 `/engagements/*/actions*` 必须从实际 route surface 消失；
- `attack_chains.py` 不得重新拥有 task materialization/orchestration。

定向验证：`103 passed, 1 skipped`；Ruff、compileall、legacy scheduler import 和
`git diff --check` 通过。`app.py` 从 14,780 行降至 14,172 行。

### R228 Runtime V3 产品装配与 app_helpers 死代码拆分（2026-12-13）

审计确认控制面仍有两个单体债：V3 的授权、scope binding、engagement starter、task
兼容投影和 terminal callback 全部内联在 `create_app()`；`app_helpers.py` 还有一整批
只在 `__all__` 和自身定义中出现的 V2 dispatch/action/probe/context helper。

本轮完成第一刀：

- 新增 `runtime_v3_app_integration.py`，独占 V3 product surface 装配：
  - run access owner 授权；
  - engagement scope snapshot / approved asset binding；
  - CTF/benchmark adapter 前置校验；
  - V3 run 与 control-plane task 的兼容绑定；
  - launch failure、finished/partial/failed task 投影；
  - engagement run starter 与 auto recovery。
- `create_app()` 只调用 `install_runtime_v3_product_surface(...)`，不再内联 V3 route
  registration、scope 校验和 run starter。
- 新增架构门禁止这些逻辑重新塞回 `app.py`。
- 按跨模块 AST 引用图删除 `app_helpers.py` 中 29 个零引用 V2 helper，共 1,040 行；
  删除后以 Ruff F821、compileall、V3/API/scope/create_app/report aggregation 测试反查动态使用。

当前规模：

- `app.py`：14,172 -> 13,822 行；
- `app_helpers.py`：14,869 -> 13,878 行；
- `runtime_v3_app_integration.py`：366 行。

定向验证：更广 V3 聚合 `315 passed`；第二轮授权/lifecycle/create_app 聚合
`56 passed`；`ruff`、`compileall`、`git diff --check` 通过。

### R229 app_helpers 第二轮死代码清理（2026-12-13）

第一轮清理后重新建立带 UTF-8 BOM 兼容的 cross-repo AST 引用图，发现 19 个函数连
services/tests/scripts 的 AST 引用都不存在，仅残留在定义和 `__all__`：

- 历史 runtime dispatch 分类/truthy/dict helper；
- web retry profile 和 missing-tool 提示；
- accepted evidence / runtime-task evidence binding；
- judge feedback guidance；
- artifact stdout 遍历；
- 无用的 JSON 写文件与 test bootstrap helper。

本轮将 19 个函数及 `__all__` 条目物理删除，共 356 行。Ruff 随后清掉因此失去消费者的
import。`app_helpers.py` 从 14,869 行降至 13,520 行，两轮累计减少 1,349 行。

定向验证：全部 Runtime V3 unit、create_app、enhancement smoke 和 report/action consistency
共 `316 passed`；Ruff、compileall、`git diff --check` 通过。

### R230 Engagement feature route composition 拆分（2026-12-13）

`create_app()` 仍直接装配 web traffic、conversation memory、PoC、browser session、learning、
test identity、RoE、SPA、API contract、stage1、agent context、channel journal、canary、
stage gate、asset、report、ZAP 和 misc 共 18 组 engagement routes。

本轮新增 `engagement_route_composition.py`，以显式 `EngagementRouteCallbacks` 接收跨模块
回调，并从 runtime dependency object 消费 stores/caches/settings：

- `app.py` 不再 import 或直接调用这些 route registrar；
- callback partial 的构造集中在 app 的一次调用点，责任边界清楚；
- active store/cache 不再在 app 中重复展开成几十个局部变量；
- 新增架构门禁止这组 route registrar 回流 `create_app`。

规模：`app.py` 13,822 -> 13,711；`engagement_route_composition.py` 205 行。

定向验证：Runtime V3 API/scope/execution/frontend/legacy、create_app、enhancement、mission report
共 `59 passed`；Ruff、compileall、`git diff --check` 通过。

### R231 Admin/system route composition 拆分（2026-12-13）

继续把 `create_app()` 中的管理面路由拆出，新增 `admin_route_composition.py`，集中装配：

- missions、skills、conversations；
- runtime config、system、knowledge、model provider；
- reports、MCP connectors、CVE intel；
- evidence learning、probe specs、payloads learned。

跨模块函数通过 `AdminRouteCallbacks` 显式传入；stores、caches、settings 只从 runtime dependency
object 消费。`app.py` 不再 import 这 13 个 route registrar，也不重复展开相关 callback partial。

新增架构门禁止管理面 route registrar 回流 `create_app`。

规模：`app.py` 13,711 -> 13,637；`admin_route_composition.py` 181 行。

定向验证：create_app、Runtime V3 API/scope/execution/frontend/legacy、mission report、interactions、
knowledge usage 共 `66 passed`；Ruff、compileall、`git diff --check` 通过。

### R232 Control-plane 组合边界最终收口（2026-12-13）

继续删除 `create_app()` 的最后一批内联装配和旧聚合层入口：

- platform/governance、hooks、schedules、notifications、secrets 路由进入
  `platform_route_composition.py`；启动期 secret mirror 同属该组合边界；
- Skill engagement selection 写路径移入 `route_skills.py`，由 engagement 与 mission
  两个入口复用同一领域命令；
- governance token middleware、多租户 owner/knowledge guard、应用 lifespan、
  engagement WebSocket 和 ContractViolation handler 分别拥有独立模块；
- `create_app()` 不再包含任何 `@app.*` 内联注册，新增架构门直接禁止回流；
- 以跨仓库 AST 可达性图复核 `app_helpers.py`，只删除真正外部零引用、内部零调用且不在
  `__all__` 的 `_tool_envelope_command`。

该结构批次的 clean commit `1bfcc8850` 通过完整离线门：

- release regression：unit `3556 passed`、guard `174 passed`、
  deterministic replay `87/87`、frontend typecheck/build/bundle PASS、failures `0`；
- holdout：`139 passed`；
- wheel：416 entries，legacy runtime / scheduler / worker / retired action route
  forbidden entries 为 `0`，新增组合模块全部入包。

### R233 AgentKernel.run 动作状态机拆分（2026-12-13）

`AgentKernel.run()` 原为 995 行，同时包含 provider retry、上下文构建、动作校验、
Tool 执行、observation/claim/Judge、evaluator submission 和 finish verification。

本轮先按模型公开动作的稳定语义拆分，不改变事件顺序、checkpoint、异常归一化或终止规则：

- `_decide_next_action`：control pause/cancel、capability/preflight、context、provider retry、
  JSON 恢复以及 protocol/provider failure 预算；
- `_handle_finish_action`：finish 前置条件、verifier 和 verification terminal/pause；
- `_handle_solution_submission`：evaluator 提交、反馈 observation 与官方 verdict；
- `_record_model_observation_action`：普通 observation 与 claim/Judge/verdict 路径；
- `_execute_tool_action`：platform-only 参数拒绝、capability 拒绝、tool start/finish/failed；
- 新增架构门要求 `run()` 保持不超过 450 行，并必须委托决策阶段和四个动作处理器。

规模：`run()` 995 -> 390 行。定向验证：kernel、termination、Judge、provider、ReAct、
recovery、fault recovery、vertical slice、architecture contract 共 `74 passed`；
Ruff、compileall、`git diff --check` 通过。

### R243 Agent runtime context window projection 拆分（2026-12-13）

新增 `agent_runtime_context.py`，迁出 26 个只读 context projection 函数：

* `build_agent_runtime_context_window` 与 overflow state；
* resource-read envelope summary/resource refs；
* web assessment、framework assembly、Host run/event fact summaries；
* knowledge/skill/source normalization 与 token-safe bounded helpers。

task mutation、lease reconciliation 和 snapshot construction 不迁移。`agent_runtime.py` 继续
re-export。新增架构门禁止 context projection 回流。

规模：`agent_runtime.py` 3,908 -> 3,308；`agent_runtime_context.py` 761 行。定向验证：
agent context golden/forced skills/knowledge、runtime projection、create_app、architecture
共 `52 passed`；Ruff、compileall、`git diff --check` 通过。

### R247 严格二次拆分与 Phase 3 冻结点（2026-12-14）

按“10k 不是拆分标准”的要求继续拆分四个聚合文件：

- `app.py`：9,802 -> 5,574 行；抽出 report writer service、runtime status/cockpit/readiness service；
- `app_helpers.py`：9,884 -> 4,815 行；抽出 agent context、Stage1 web、agent proposal/tool catalog service；
- `agent_framework_bridge.py`：5,118 -> 2,705 行；抽出 obligation/proof/verdict lifecycle；
- `agent_runtime.py`：保持 2,955 行，仅作为 task/session/runtime contract facade；
- 新 service 文件全部低于 4,000 行，最大 `agent_context_service.py` 3,090 行。

新增严格架构上限：app 6,000、app_helpers 5,200、bridge 3,000、runtime 3,200；
service 文件 4,000。Phase 3 第一轮实验能力冻结在标签 `runtime-v3-phase3-exp-1`，
严格拆分完成和全量门通过前不再继续叠加能力。

代表性 create_app/report/runtime/proposal/monkeypatch 回归 `81 passed`。

#### R247 严格收口补记

上一轮仍只按物理行数完成第一层拆分，未达到最新标准。本轮继续按生命周期和投影族迁移：

- 新增 `app_auth_composition.py`、`app_cold_start.py`，认证/多租户装配和冷启动预热离开 `app.py`；
- 删除未使用的 Worker Pool in-process preflight 类，并删除其独占导入；
- 新增 `coverage_evidence_service.py`、`benchmark_verdict_service.py`，迁出 coverage/evidence 读模型与
  benchmark verdict 归一化；
- 新增 `runtime_dispatch_projection.py`、`mcp_event_projection.py`，迁出 dispatch/worker-pool 和
  MCP event payload 投影；
- 新增 `framework_production_status.py`、`agent_runtime_projection.py`，
  迁出 graph production status 和 task lifecycle/worker projection；
- 新增 `agent_knowledge_context.py`，迁出 knowledge query/search 与 skill body 投影；
- 恢复 app_helpers monkeypatch 兼容路径，不改变原测试断言。

规模：`app.py` 5,574 -> 3,207；`app_helpers.py` 4,815 -> 4,435；
`agent_framework_bridge.py` 2,705 -> 2,386；`agent_runtime.py` 2,955 -> 2,555；
`create_app` 1,528 -> 787。架构门收紧为 app 3,300、helpers 4,500、bridge 2,450、
runtime 2,600，并新增 nonblank 行数、`create_app <= 850`、owned service 3,400 行和
单函数 650 行上限。

Phase 3 恢复前设计已补入 `docs/runtime-v3-contracts/14-phase-3-capability-packs.md`，
明确 manifest/provenance、ExecutionEnvironment/provider chain、动态激活、portable/MCP、
ChallengeSession 和准入回归。第一切片已实现 capability manifest hash、owner/source/version、
依赖闭包、重复 identity 拒绝和 search provenance；capability pack 定向回归 `8 passed`，
Runtime V3 相关回归 `93 passed`。architecture + guard `208 passed`。

正式门禁在 clean code commit `fddbb357ce7c8ae1ba6b15c9cf460d930a8387ff` 上通过：
release regression `3589 -> 3595 passed`，dirty=false，deterministic replay、
frontend typecheck/build/bundle 全部通过，failures=[]；holdout `154 passed`，dirty=false。
首次 clean gate 暴露的 6 个失败均为拆分后的源码 owner 定位未更新，已改为读取真实 owner
模块，断言和验收规则未放宽。未启动 live run。

### R270 Runtime V3-only product cutover and legacy execution removal（2026-12-17）

本轮不再保留“冻结但可重组”的旧入口，而是把旧执行路径从产品树、发布包和主界面物理移除：

- `services/api/netsec_legacy_v2_runtime` 17 个旧执行/回归模块迁出产品目录，仅保留在
  `tests/fixtures/netsec_legacy_v2_runtime` 作为不可执行的回归夹具；`.gitattributes`
  对 `tests` 设置 `export-ignore`，打包脚本和 Kali 包校验同时拒绝旧 runtime 进入发布包；
- 删除 `POST /runtime-v3/runs` 的 410 兼容壳与
  `GET /runtime-v3/engagements/{engagement_id}/host-runs/{run_id}` 别名；run 只能由带
  engagement scope 的统一入口创建；
- 健康能力清单用 `runtime_v3` 取代 `agent_runtime` 和旧 graph capability，系统状态不再
  暴露 `legacy_compatibility` 执行槽；
- Agent、Task Center、Reports 三个主入口改为纯 Runtime V3 surface；删除旧会话侧栏、
  AgentConversationConsole 和 15 个已无调用方的 cockpit 旧控制组件；
- 修复浏览器实测发现的 12 栅格塌缩：RuntimeV3RunsPanel 根节点现在是完整
  `span-12 runtime-v3-runs-panel`，V3 页面不再被 Ant Design Space 压成 65px 单列；
- 最终改进方案与 Runtime V3 architecture 文档同步删除“V2 冻结/只读兼容/回滚旧入口”
  设计，改为 V3 单一执行 owner、旧 trace 仅测试夹具、回滚只退干净 V3 release。

定向验证：Runtime V3 API/架构/前端合同、旧入口删除、runtime ownership、执行权威、
部署资产、release gate/replay、文档布局及 body/status 文本守卫均通过；前端
typecheck/build/bundle budget 通过。旧 87 条 deterministic replay 仍通过，历史回归证据未删。

### R271 Prompt-cache 与模型 action history 根因修复（2026-12-18）

部署 `1f9a617d9eda` 后启动一次只从自然语言目标开始的 live acceptance。运行在
10 turns / 21 model calls 时已累计 11 次 contract failure、cache 只有 37.25%，继续运行
必然无法通过 `contract_failure_count=0` 与 cache>=90% 门，因此提前取消并保留完整事件，
没有中途改代码或手工补状态。

失败不是模型偶发：上下文把此前动作以
`{"entry_type":"action","turn":...,"kind":...,"content":"<完整内部 action>"}` 的 harness
包装作为 assistant 消息发给模型，包装内还包含 `evidence_refs` 等平台字段。模型因而
学习并回抄 transcript wrapper；11 次错误中 9 次是同一模式，另有 1 次无害的 `type`/`kind`
同义字段和 1 次由泄漏历史学到的 `evidence_refs`。

同时，最大的稳定内容——37 个 capability schema 和 professional command catalog——
被放在每轮重建的 `Current state` 末尾。每轮追加 action/observation 后，上一轮整个
current-state 都无法命中缓存，这是 cache 远低于 90% 的结构性根因。

本轮根因修复：

- assistant history 只发送实际、有界、按 kind 投影的动作 JSON；不得包含
  `entry_type`、`turn`、`content` 包装或 `evidence_refs` 等平台字段；
- 模型输入只做无害同义字段归一化（`type` → `kind`），system 明确单一形状但不泄漏
  平台保留字段名；
- immutable task/Role/Skill/action program 之后追加确定性的 active capability/CLI
  catalog 缓存段；同 pack 集下保持稳定，pack 激活只改变该后缀一次；模型目录不再在
  volatile tail 重复；
- evidence pointer 压缩为最多 160 字符的定位摘要，移除 prompt 不需要的 artifact hash；
  每条 observation history 保留 opaque `artifact_ref`，volatile tail 只重复最近 2 条
  pointer 和总数，旧证据仍可从 append-only history 读取；
- 新增真实失败形状回归：assistant history 无 wrapper、无平台字段、37 个能力与 32 轮
  append-only 历史（含 32 个 evidence pointers）下 cache 复用>=90%，capability catalog
  变化不改变 task program 前缀。

定向验证：上下文、Kernel、执行、架构合同、ViewModel、文档、计划合同和文本/DSL 守卫
共 `145 passed, 1 skipped`；Ruff 与 `git diff --check` 通过。修复尚未宣称 live 通过，
必须先跑 clean release regression、holdout、重新打包部署后再做下一次验收。

### R272 Provider-native tool calling 根因切替（2026-12-18）

在 R271 的 clean 部署 `92194535e` 上再次只从自然语言目标启动 live acceptance。运行到
76 turns / 81 calls 时 cache 已恢复到 `96.06%`，但出现 5 次确定性 contract failure，
findings 仍为 0，因此取消运行并保留证据。R271 把 capability schema 前移后解决了缓存问题，
但没有解决 action surface 本身：模型仍被要求返回自研 JSON action envelope，实际输出却是
裸工具参数对象（例如 `{"command":"..."}`、`{"operation":"fill",...}`、
`{"expression":"..."}`），说明继续给 envelope 增加归一化补丁只会扩大一套模型必须学习的
平台 DSL，且永远追不完 provider 的原生 function-calling 行为。

本轮按模型/平台所有权做结构性替换，而不是再加一种解析别名：

- 新增 `runtime_v3/model_tools.py` 与 `runtime_v3/model_runtime.py`，把 active capability
  与允许的控制动作转成确定性的 provider-native function definitions；API 主循环和
  portable CLI 共用同一实现，不再保留 `ACTION_PROTOCOLS`、`model_action_protocols`、
  `action_shapes` 或模型 action JSON fallback；
- 模型通过标准 `tools` / `tool_calls` 调用函数，平台只做 schema 映射、平台保留字段拒绝、
  scope/policy/approval、artifact/evidence 和 Kernel 授权；未知函数、多函数调用或缺失
  native call 均 fail-closed，不执行任何猜测动作；
- flat capability schema 与 JSON-Schema 输入都保留声明的 required/optional 与
  `additionalProperties` 语义；`session_id`、`cleanup_for`、`baseline_observation_id`
  等平台字段既不会出现在工具定义中，也会在回传参数中被拒绝；
- 历史记录在传输边界重放为 assistant `tool_calls` + `role=tool` observation，不再把
  持久化的 action JSON 作为 few-shot 示例；历史 observation 保留 opaque `artifact_ref`
  供后续 artifact 读取，平台内部 wrapper 与 evidence id 仍不外泄；
- provider 不返回 native `tool_calls` 时直接记录协议错误，不再从 content JSON 推断动作；
  provider usage/cache 计数仍在协议错误前落账，便于诚实诊断；
- 新增 guard 与回归覆盖：native capability/control 映射、flat/JSON-Schema 参数语义、平台
  字段过滤、未知/多调用拒绝、append-only tool history 的 >=90% cache 计算、portable HTTP
  端到端 loop，以及 API/CLI 源码中禁止重新出现 `action_shapes` / 旧 protocol registry。

定向验证：Runtime V3 execution/context/kernel/contracts/agent-surface/headless/portable
与 DSL guard 共 `155 passed, 1 skipped`；Ruff、`py_compile` 通过。此前 R271 的 96% cache
仍只作为“缓存根因已定位”的证据，不替代本次 native calling 的 clean release gate。
本轮尚未启动新的 live run；后续必须先完成 clean regression、holdout、重新打包部署和
一次无人工补状态的端到端验收，才能宣称阶段 0-8 收口。

### R273 持久化 run 取消生命周期根因修复（2026-12-18）

R272 的 clean commit `225338878` 已通过 release regression（unit `3904 passed`、frontend
typecheck/build/bundle 全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`），
并部署到 Kali `r215-225338878`：exact commit/package SHA、strict-clean package、
HTTP/LDAP interaction、DVWA preflight 和全部 8 个角色的 `deepseek-flash` 配置均核对通过。

在清理一个历史 paused run（记录为 `deepseek-v4-pro`）时，`POST /runtime-v3/runs/{id}:cancel`
返回 500。确定性 traceback 为：无活跃线程的随机取消分支先通过
`_request_from_stored_task` 重建请求，再 `start()` 重新物化当前 TaskSpec；当前角色配置/
模型绑定与历史 run 不同，event store 正确以 `RunIdentityConflict` 拒绝写入，但取消因此
被模型/provider 配置耦合阻断。该问题不是旧数据偶发：任何进程重启后的 paused/planned run
都会遇到同类风险，且终态 run 再点取消也可能走同一重建路径。

本轮把取消重新归为平台生命周期控制，而不是一次模型 run：

- `AgentKernel.cancel_stored` 直接消费持久化 task/event stream，不重建 TaskSpec、不实例化
  当前 provider/model、不执行任何工具；现有 observations、evidence ledger、steps 和
  transcript 先从 canonical events 恢复后再写取消 observation、报告和 `RUN_CANCELLED`；
- 对 pending tool action 在缺少 capability 元数据时保守标记 `cleanup_required=true`，
  不把未知副作用伪装成 read-only 或无影响；
- `RuntimeV3RunManager.cancel` 对 paused/planned 无线程 run 获取当前 lease 后直接写终态，
  对任意已经 terminal 的 `succeeded/partial/failed/cancelled` run 返回原 summary 的幂等
  no-op；终态 observer 在直接取消路径也会触发，确保任务中心/控制面投影同步；
- API 对 lease/terminal 冲突返回 409，而不是泄露 500；活跃线程路径仍以协作 control 停止
  并等待清理，不能覆盖已有成功/失败结果。

新增回归覆盖：旧 provider 历史 paused run 在更换当前模型配置后仍可在新 manager 中取消，
历史 evidence/step 保留，不产生 `RUN_RESUMED`；已成功 run 再取消保持 succeeded 且不追加
`RUN_CANCELLED`；已有 running cancel 与 pending-side-effect recovery 语义保持。定向取消、
生命周期与 API 合同回归通过，Ruff 与 `git diff --check` 通过。此轮需要重新跑 clean
release regression/holdout 并重新打包部署，之后才恢复最终 live 验收；此前 `225338878`
的 96% cache 部署只作为诊断基线，不替代修复后的验收。

### R274 历史终态遮蔽当前 paused 状态修复（2026-12-18）

R273 的 clean commit `0f0dd838c` 通过 release regression（unit `3907 passed`、frontend
全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`）并部署为 Kali
`r216-0f0dd838c`。在实机调用 `:cancel` 清理历史 paused run 时，API 返回 200 但状态仍为
paused；事件流没有新增取消行。诊断副本复现返回 `failed/provider_failed`，进一步确认该
run 的真实历史是 `run.finished(provider_failed) -> run.resumed -> run.paused`。

根因是 `AgentKernel.cancel` 顺序扫描事件时，遇到第一个历史 `run.finished` 就提前返回，
没有像 `run()` 那样先取最新的 lifecycle state event（`finished/cancelled/resumed`）；
因此一次成功 resume 之前的历史终态会永久遮蔽当前仍可取消的 paused/running 状态。该缺陷
与模型/provider 配置无关，但在“失败修复后续跑、随后暂停”的真实恢复路径上稳定触发。

修复为：取消/终态分类只读取最后一个 lifecycle state event；若最新事件是 `run.resumed`
则继续、不得被更早的 `finished/cancelled` 遮蔽；只有最新 state event 确为终态时才返回
幂等 no-op。新增回归构造 `failed -> resumed -> paused -> cancel` 事件序列，断言取消生成
新的 `run.cancelled` 与报告而不是返回旧 failed；保留原有 `pending-side-effect`、running
cancel 和 terminal no-op 测试。Ruff、compile 与 `git diff --check` 通过。该修复仍需重新
clean release regression/holdout、重新打包部署并再次在真实 r216 数据库副本验证无事件写入
歧义后才能开始唯一 live acceptance。

### R275 唯一 live acceptance：lease 过期/续租语义修复（2026-12-18）

R274 的 clean commit `37c808f5a` 通过 release regression（unit `3908 passed`、frontend
全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`）并部署 Kali
`r217-37c808f5a`。真实历史取消复验成功：paused run 转为 cancelled，追加
`report.started/report.completed/run.cancelled`，重复取消保持事件数不变。

随后按真实用户路径创建 `eng_v3_acceptance_20261217_215608` 并发起唯一 live acceptance
`v3-c4becc23717644d7afffacc191330aca`（只给自然语言 web objective，默认能力包、
`kali-full`、`max_steps=96`）。运行正常推进到 32 turns：

- evidence 20，model calls 34，cache `92.93%`，contract failures 0，duplicates 9；
- 尚未形成 accepted finding；在第 31 次 browser navigation 后，事件时间从
  `2026-12-17T21:57:04Z` 跳到 `2026-12-18T03:54:39Z`（约 5h58m，与宿主休眠/时钟跳跃一致），
  随后以 `platform_failed` 结束，summary 为 `runtime v3 execution crashed: LeaseConflict:
  event append requires current run lease`。

根因有两层：

1. `RuntimeV3EventStore.append_event` 把 lease `expires_at` 直接当作原 owner 的写入拒绝条件；
   TTL 本应只限制其他 worker 何时可以接管。宿主休眠/时钟跳跃后，原 owner 尚未被接管，
   主线程恢复写事件时却先于续租线程看到过期 lease，于是把健康运行打成平台失败。
2. manager 的续租线程只要遇到一次瞬时 store/SQLite 异常就立刻设置 cancel 并退出，
   没有在 TTL 窗口内重试，导致可恢复基础设施抖动被放大为整轮回退。

修复为 owner fencing：append 只要求当前 lease 行存在且 owner 与之相同；其他 worker 只有在
lease 过期后才能接管，接管后旧 owner 因 owner 不匹配被拒绝。manager 续租在 lease TTL
窗口内对瞬时异常按 `LEASE_RENEW_RETRY_SECONDS` 重试，只有明确 `LeaseConflict` 竞争接管才
进入取消控制。新增回归：同一 owner 在过期后仍可写、另一 worker 接管后旧 owner 立即被
fence、manager 续租经两次瞬时异常仍继续且最终释放 lease；原有等待者和 takeover 测试保持。
该修复尚未宣称 live 通过，必须先重新 clean release regression/holdout、重新打包部署，
再从自然语言目标重跑唯一验收。

### R276 Native tool call 并行批次支持（2026-12-18）

R275 的 clean commit `50af55458` 通过 release regression（unit `3911 passed`、frontend
全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`）并部署 Kali
`r218-50af55458`。随后再从自然语言目标启动 live acceptance
`v3-7bfc9c0171594620a09c7a2a24019b60`，首个回合即出现 1 次 contract failure：模型按标准
native function calling 一次返回 2 个独立 capability call，平台仍强制“每轮恰好一个”。
继续运行已不可能通过 `contract_failure_count=0` 门槛，因此在 14 turns / cache 94.48% /
evidence 8 时主动取消，保留诊断，不浪费预算。

根因是 R272 切到原生 tool calling 时只处理了 `tool_calls[0]`，把并行多调用视为 DSL 时代的
非法多层输出。OpenAI/DeepSeek 原生协议允许多个 function call；拒绝它是平台限制模型，
不是模型错误。本轮补齐标准语义：

- 每个 turn 允许 1–8 个 provider-native capability call；超过上限、未知工具、混合任何
  control/terminal 函数（observation/reflect/delegate/submit_solution/ask/finish）均
  fail-closed，避免把终态或审批控制丢进批量执行；
- 合法 capability batch 按 provider 顺序缓存到 model call adapter，Kernel 不插入额外
  provider 请求，逐项执行完批次后下一次才真正调用模型；过程中不复制 usage/cache/cost；
- `MODEL_DECISION` 事件显式记录 `model_invocation`，ViewModel 的 model_calls 只统计真实
  provider 调用或真实 verifier 调用，不因排队动作虚增；queued action 的 `last_usage` 为空；
- 历史仍以 canonical action/observation 形式逐项落账，恢复不会重放 destructive call；
  control/terminal 仍必须单个调用。

新增回归覆盖：单 provider 响应两个 capability calls 被依次取完且 provider 只调用一次；
Kernel 端到端执行两个 capability 后 finish 成功，`model_calls=2` 而 `turn_count=3`、
contract failure=0；并行 control batch、未知工具、过大 batch 均被拒绝；Ruff/compile、
Runtime V3 完整相关回归通过。此修复仍需重新 clean release regression/holdout、重新
打包部署后再恢复 live 验收。

### R277 Ordered native batch 与 run-scoped 队列（2026-12-18）

R276 的 clean commit `8fd3c25eb` 通过 release regression（unit `3913 passed`、frontend
全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`）并部署 Kali
`r219-8fd3c25eb`。随后 live acceptance `v3-965caeea6d214709a9bb2ca9f433b5fa` 在第 12 个
reasoning step 出现 1 次 contract failure：模型在同一原生 batch 中既调用 capability，又调用
`record_observation`。R276 的“parallel batch 只能含 capability”仍是平台额外施加的 DSL
级限制；标准 native tool calling 并未禁止，且模型用同批调用表达“先取证据再陈述发现”
是合理行为。为保持 `contract_failure_count=0` 资格，run 在 43 turns / evidence 25 /
cache 93.71% / findings 0 时取消并保留诊断。

本轮移除 call-kind 限制并保持确定性所有权：

- 一个 provider turn 可返回 1–8 个合法 native calls（capability/control/terminal 均可），
  Runtime V3 按 provider 给出顺序逐项执行；`finish`/`ask` 一旦到达即终止该 batch 的后续
  queued call，不静默重排；
- pending batch 由 `run_id` 分桶保存，concurrent/parent delegation 的子 run 不会误消费父
  队列；队列动作仍逐项写入 canonical action/observation，不在排队时复制模型 usage/cost；
- 只有未知工具、超上限、参数/平台字段非法等真正协议错误 fail-closed；合法控制调用不再
  制造 contract failure。

新增回归覆盖：mixed capability + record_observation batch 按序 drain；父/子 run 各自队列
隔离；oversized batch 与 unknown tool 仍拒绝；Kernel 端到端两个 capability + finish，
`turn_count=3` 而 `model_calls=2`、contract failure=0。定向 Runtime V3/ViewModel/guard
通过，Ruff/compile 与 `git diff --check` 通过。此修复仍需重新 clean release
regression/holdout、重新打包部署，之后才能恢复 live 验收。

### R278 Judge 证据内容投影修复（2026-12-18）

R277 的 clean commit `9d3ef4674` 通过 release regression（unit `3914 passed`、frontend
全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`）并部署 Kali
`r220-9d3ef4674`。随后 live acceptance
`v3-9956da4b791d436bb9f67da632f1ee9f` 运行到 45 turns / evidence 33 / cache 93.33% /
contract failures 0，batch 不再报协议错误；但 findings 转化明显异常，多个真实 claim
被 Judge 拒绝。直接检查 `claim.submitted` 与 `verdict.recorded`：

- 模型提交了真实 HTTP 响应 claim（302 Location/Server headers、login.php 200 HTML body）；
- Judge 却只收到 `summary="HTTP 200"` / `summary="HTTP 302"` 与 artifact 元数据，因此
  正确指出“无法从 supplied evidence 验证 Location、Server 或 HTML body”，拒绝 claim。

根因不是模型或 Judge 推理，而是平台在 `_record_model_observation_action` 中只把
`EvidenceRecord` 的摘要和 artifact metadata 交给 Judge，把 Tool Runtime 实际产生并已向
Agent 展示的 `Observation.payload`（headers、status、output_excerpt 等）丢掉了。平台让
模型基于正文/headers 发现并陈述事实，却让独立 Judge 看不到同一事实，是明确的 verification
输入缺陷。

修复为统一 bounded observed payload projection：

- Judge 对每个 cited evidence 除了 canonical EvidenceRecord，还收到对应 observation 的
  状态、摘要、target/trust/error 及同一 `payload` 的安全投影（HTTP headers/status、
  browser/shell 的 output excerpt 等）；
- 复用 `redact_evidence_value` / `redact_evidence_text` 做结构化与文本脱敏，移除
  platform-only 字段和 artifact/usage 内部指针；每个 evidence payload 序列化上限 4,000
  chars，超限退化为脱敏后的 bounded output excerpt，确保 Judge prompt 有界；
- Judge 不再依赖一行 summary label 作结论，模型看到的真实证据内容与 Judge 评审内容同源；
  objective verifier 仍只消费 accepted claims，避免复制 Judge 权威。

新增回归：证据工具产生 HTTP headers/body excerpt 与 `mutation_id`，Judge 收到的 payload
包含真实 Server/status/output excerpt、Set-Cookie 被脱敏且 platform-only 字段被移除；
既有 accepted/rejected、canonical finding、report provenance 全部保持。定向测试与
Ruff/compile 通过。该修复需重新 clean release regression/holdout、重新打包部署后再继续
live acceptance。

### R279 Form-login 会话能力与幂等 action reuse（2026-12-18）

R278 的 clean commit `6f3510fb6` 通过 release regression（unit `3914 passed`、frontend
全过、`dirty=false`、`failures=[]`）与 holdout（`166 passed`）并部署 Kali
`r221-6f3510fb6`。live acceptance `v3-c734d643804f43ecb8dc0474d8e92212` 运行到 96 turns
以 `partial / budget_exhausted` 结束：evidence 74、findings 2、contract failures 0、
cache 96.71%，但 duplicates 52。逐事件复盘有三个通用能力缺陷：

1. `web.browser.evaluate` 提交登录是 external side effect，平台要求 target baseline/rollback；
   模型先以错误 selector（页面实际为 `username/password`）尝试 fill，再用 JS submit 后为了
   消 mutation debt 反复 navigate logout，认证会话因此反复丢失；
2. `shell.exec`/`exec.process.run` 没有与 root task 匹配的 exact baseline，模型多次执行
   `id/pwd/ls` 等只读意图都被 `baseline_required` 挡住，消耗多轮；
3. Kernel 没有 action-result 复用层，相同 GET/browser navigate/blocked shell 被反复作为新的
   accepted tool action 执行，duplicates 最终到 52，且模型无法从平台获知“该结果已存在”。

本轮按通用能力而非 DVWA 特例修复：

- 在 `web-api` 增加模型可选的 `web.session.login`：只依赖页面可见 password input 与同 form
  的 username/submit 元素，自动 fill/click（无 submit 时 press Enter）、等待导航并回传
  post-login URL/title/cookie names/body excerpt；凭据不回显、HTML/文本中的密码值也会替换；
  成功会话的 cookie 值仅在平台内部桥接到同 task 的 HTTP cookie jar，让 browser/http
  capabilities 共享认证态但不向模型或 evidence 暴露 cookie 值；不包含 DVWA URL、字段名、
  selector 或固定流程；
- 该能力是 browser task resource 状态变更而非目标业务 mutation：`requires_cleanup=false`，
  执行后不产生 target rollback 债务，浏览器 context 在运行/取消清理时统一关闭，避免模型
  为了清债而 logout 丢掉认证会话；
- Kernel 增加 exact action-result cache：相同 capability+arguments 的确定性结果在重复请求时
  不执行第二次，记录 `action.rejected` 并返回带 `cache_reused=true` 的 bounded observation。
  read-only key 绑定 state epoch，任何 side effect 会失效旧只读缓存；side-effect key 保留到
  verified cleanup；retryable failure/pending approval 不冻结，允许合法重试；ViewModel 只把
  非 retryable 的重复 accepted tool action 计为 duplicate；
- 更新 `shell.exec`/`exec.process.run`/`web.http.request` 工具描述与稳定 prompt：目标 HTTP
  走 `web.http.request`/`web.session.login`，标准单 CLI 走 `exec.process.run`，raw shell
  只用于复合/有状态命令；证据确认独立问题时调用 `record_observation` 提交 claim。

新增回归：`web.session.login` 经 ToolRuntime/auto approval 在无 baseline 情况下完成登录、
凭据不进入 payload、会话产生但不带 cleanup debt；相同成功 tool action 只执行一次并得到
cached observation、duplicate metric=0；side effect 会失效旧 read-only cache，使登录后同 URL
重新读取。定向 domain-pack/kernel/ViewModel 测试与 Ruff/compile 通过。该修复仍需重新
clean release regression/holdout、重新打包部署，之后才能再次 live 验收。

### R280 Frontend product hierarchy, V3 truth and i18n closure（2026-12-18）

产品不变量：Runtime V3 前端必须继承 V2 成熟的操作层级，主对话/运行进度优先，配置按需
展开，所有统计来自同一批 engagement-scoped V3 run 投影；中文/英文界面不得暴露裸 key、
未本地化标题或依赖视口宽度的横向溢出。

根因不是样式微调，而是 V3 cutover 时把 Cockpit 退化成“概览 + 表单 + 运行列表”：

1. V2 的主对话/进度视图与右侧下一步栏被移除，运行创建表单永久展开并占据首屏；
2. Task Center 的 `taskCenterProjectFilter` 初始为字面量 `all`，又被当作自由文本搜索词，
   导致项目列表默认显示“还没有可选项目”；从 Scope 进入时还把 engagement id 写进搜索框；
3. Reports 顶部指标仍读旧 `evidenceCount/eventCount` props，实际已有 74 evidence 的 V3 run
   页面却显示 0；`RuntimeV3RunPanel` 的隐式 grid 轨道被长标题/标签撑宽，造成横向溢出；
4. 运行来源与 40 个能力包在默认视图中形成长文本墙，中文标题残留 `Agent Cockpit`、`Runtime
   V3`、`Scope`、`Evaluator`、`Claim`、`Verdict` 等英文，观测 kind/status 也直接显示后端枚举。

本轮按通用产品结构修复，不加入任何 DVWA/benchmark 特判：

- 新增 `RuntimeV3CockpitWorkspace`：主轴展示选中运行的任务目标、最近去重后的观察进度、确认
  发现与最终报告状态；右侧 sticky rail 展示当前任务/目标、当前运行指标与最近运行；完整运行
  列表与证据/报告详情通过折叠的 `RuntimeV3RunsPanel` 和 Reports 页进入；
- `RuntimeV3RunComposer` 改为紧凑模式：默认只保留任务目标、任务类型、执行环境与启动按钮，
  能力包、资源作用域、已批准资产、最大步数、适配器与任务包进入“高级运行配置”折叠；折叠字段
  提交时使用 catalog 默认值兜底，不因隐藏字段丢失默认能力包；
- Task Center 初始筛选改为空串，并把历史 `all` 视为空筛选；从 Scope 进入不再把 engagement id
  写进自由搜索框，项目列表默认可见且可滚动；
- Reports 指标改为直接聚合 engagement-scoped Runtime V3 runs（运行数、证据、定稿报告、进行中），
  不再显示陈旧 0；运行面板用 `grid-template-columns: minmax(0, 1fr)` 与 `min-width: 0` 消除
  横向溢出；运行来源折叠，能力包使用本地化名称并以 canonical pack id 作次级标识；
- 新增/修正 zh-CN 与 en-US 的 `runtimeV3.*` 文案（6099 keys），覆盖观察 kind/status、运行
  策略、40 个能力包、Cockpit、Composer、Task Center、Reports 和 Host；中文标题不再使用
  `Agent Cockpit`/`Canonical Runtime V3` 等；侧栏宽度调到 252px，避免英文导航无谓截断；
- 报告 Markdown 标题/正文尺寸收敛，canonical report 的 H1/run id 不再以超大字号撑爆版面。

验证：`npm run typecheck`、`npm run check:i18n`、`npm run build`（含 bundle budget）通过；
新增前端合同/guard 覆盖默认筛选、Cockpit 对话层级、紧凑 Composer、V3 Reports 指标与折叠
来源，定向 `pytest` 13 passed。Playwright（Edge）在 1440×1000 与 390×844 实测 Cockpit、
Task Center、Reports、Settings、Scope 与英文模式：`document.body.scrollWidth ==
clientWidth`，无横向溢出；Task Center 项目列表默认显示，新建运行可展开，Reports 显示
74 evidence/1 final report，Cockpit 显示 96 observations + 2 findings。该修复仍需 clean
release regression/holdout、重新打包部署到 Kali 并复核 `/health` 后才能作为新的发布基线。

### R269 Phase 2 controlled task package and Host product surface closure（2026-12-16）

继续产品化路线，不启动 live run，也不把任务包解释成领域 workflow：

- 新增 `POST /runtime-v3/engagements/{id}/packages:upload`，只允许 engagement
  owner/admin；支持 ZIP/TAR/TGZ，限制 50 MiB 压缩、512 MiB 解压和 4,096 entries；
- 拒绝绝对路径、路径逃逸、重复/大小写碰撞路径、symlink、hardlink、特殊文件、
  加密 ZIP、畸形包和覆盖已有包；先在包根内暂存，再原子安装，永不执行包内容；
- 安装响应只返回包名、文件名、SHA-256、字节数、文件数和条目数；通用 Composer
  只上传并把返回包名写回 Run provenance；
- Run Detail 增加 evidence→artifact 下载和 final report Markdown 下载；下载只消费
  canonical V3 投影，不在浏览器伪造报告正文；
- Host workspace 删除 legacy run count、evidence sync、coverage gap、domain ledger、
  coverage debt、host evidence/recovery props 链，只消费选中 mission/engagement 和
  Runtime V3 run；历史数据保留为只读，不做破坏性删除；
- 空 package directory 不再退化成当前目录；畸形压缩包稳定映射为 4xx，并补齐
  大小写碰撞和特殊文件的 fail-first 回归。

验证：新增加载/越权/路径逃逸/链接/特殊文件/覆盖/畸形包/大小写碰撞测试，Runtime V3
定向 `52 passed`；Ruff、TypeScript typecheck 通过。未启动 live run；浏览器端 E2E
仍未执行，不冒充完成。

### R268 Phase 1 product catalog and generic frontend contract（2026-12-16）

按统一路线先完成产品合同层，再继续能力 Wave 3：

- 新增 engagement-scoped `GET /runtime-v3/engagements/{id}/catalog`，从已安装
  packs、16 个 Agent Role、环境 profile 和 adapter registry 动态生成选项。
- Catalog 不返回 evaluator header/body、模型密钥或平台控制状态。
- Run 创建支持服务端拥有的 `environment_profile`；显式 environment 与 profile
  互斥，避免浏览器拼接执行环境内部配置。
- `RunSummary` 增加 Role/profile、capability packs、environment id/kind、
  adapter、network/resource scope 和 task package provenance。
- 新增 catalog-driven `RuntimeV3RunComposer`，统一提交 objective、task type、
  environment、packs、adapter、scope、assets、package 和 max steps；没有按领域
  写表单或工具顺序。
- Task Center/Cockpit 自动加载通用 Composer；Run Detail 展示 provenance 并提供
  run-bound artifact 下载。
- OpenAPI contract 测试绑定 catalog endpoint、请求字段和响应 schema；前端合同
  测试禁止 composer 出现领域条件分支和 workflow 字段。

验证：Runtime V3 全量 `484 passed, 1 skipped`；前端 typecheck/build/bundle
通过；Ruff 通过。未启动 live run。Task package 上传、Host legacy metrics 清理
和更完整的浏览器 E2E 仍属于后续产品化项，未冒充完成。

### R267 capability depth wave 2 and stable Role catalog（2026-12-15）

本轮继续在统一平台内补能力与上下文，不新增领域 workflow：

- 新增 task-scoped interactive byte process，Local/Container/SSH runner 都可提供
  长生命周期进程；模型只看到 start/send/receive/exchange/close，不持有内部
  session id，cleanup 由运行结束统一关闭。
- OSINT 增加 canonical source profile 和独立来源 corroboration confidence；
  明确 confidence 只表示来源互相支持，不表示事实为真。
- Adversarial 增加 JSONL telemetry provider/action/outcome/notable event 汇总。
- Host/AD 增加 identity analysis，识别 SPN、AS-REP、constrained/RBCD/
  unconstrained delegation、adminCount 和 password-not-required。
- 新增 `AgentRoleSummary` 并进入 `ModelVisibleContext.available_roles`。Role 目录
  包含 role/profile/domains/task types/summary/Skill ids，位于 stable system
  prefix 并参与 hash，以兼顾模型选择与 prompt cache。
- Domain profiles 启用 bounded delegation：16 个公开 Role 可被模型选择，
  allowlist/depth/budget 由平台校验；模型自行决定是否委派及委派给谁。
- 新增机械 guard：Kernel/Context/ToolRuntime/termination/evidence 禁止对安全
  领域 `task_type` 分支或固定工具序列；capability provider 禁止 import
  AgentKernel 或读取 `task_type`。

验证：Runtime V3 全量 `478 passed, 1 skipped`；Role catalog、delegation、portable
headless、provider 和架构 guard 定向测试通过；Ruff 通过。未启动 live run。

### R266 capability depth wave 1（2026-12-15）

架构入口完成后，本轮开始补领域深度，仍不启动 live run：

- Network scope 增加 CIDR、嵌套 CIDR 和 `*.domain` 授权；普通 exact scope 的
  scheme/host/port/path 语义保持不变，wildcard 不授权 apex 或后缀混淆域名。
- Recon 增加 reverse DNS、bounded CIDR expansion 和 TLS SAN names。
- Cloud 增加 IAM policy 结构化分析和 Kubernetes manifest privilege/host namespace/
  hostPath/root/service-account 风险投影。
- Repair 增加统一 diff 应用 provider；只接受上下文完全匹配的 hunk，拒绝重叠、
  越界和不匹配 patch。
- Pwn cyclic pattern 改为真正的 de Bruijn 序列，而不是三段拼接近似。

验证：Runtime V3 全量 `469 passed, 1 skipped`；新增 scope/provider 定向测试通过；
Ruff 通过。未启动 live run。

### R265 capability architecture before live evaluation（2026-12-15）

本轮按“先把能力架构支持做完，再谈 live 质量”推进，不再用靶场结果驱动领域
补丁。Kernel 主循环未新增领域分支；变化集中在 contracts、scope、capability
packs、providers 和 declarative Agent surfaces。

完成内容：

- 新增通用 `resource` scope。Cloud/K8s 使用 `resource_scope_targets` 的精确或
  层级前缀授权，空 scope/跨账号/跨集群在 provider 执行前 fail closed。
- 新增并安装 9 个 baseline packs：`recon`、`osint`、`cloud`、`repair`、
  `vulnerability-discovery`、`binary-pwn`、`api-schema`、`adversarial`、
  `forensics-timeline`。
- Recon 具备 DNS/TLS/TCP/HTTP handler；OSINT 具备 source-attributed HTTP 和实体抽取；
  Cloud 具备 resource-scoped aws/az/gcloud/kubectl provider；Repair 具备 workspace
  write/replace/test/diff；Discovery 具备 source index/search/diff；Pwn 具备 cyclic
  pattern、ROP 和 process；API 具备 OpenAPI/Swagger 结构化检查；Adversarial 具备
  高风险命令和 timeline；Forensics 增加文件时间线。
- Domain Agent surface 增加 primary/supporting capability pack 元数据。Role 仍不
  过滤执行目录，新 pack 只扩大发现和执行能力。
- 专业工具目录加入 aws、az、gcloud、kubectl、semgrep、osv-scanner、ghidra、jadx、
  volatility3 和 SleuthKit，模型可发现真实 CLI，而不是只知道模糊领域名称。
- 能力矩阵不再存在 `missing` 行：缺失项降为 `partial baseline`。这表示架构路径和
  provider 已存在，不表示领域深度、fixture/holdout 或 live 质量已经完成。

验证：Runtime V3 全量 `464 passed, 1 skipped`；holdout 测试体 `161 passed`（工作树
未提交时 gate 因 dirty 拒绝通过，合同本身无失败）；Ruff 通过。未启动 live run。

### R264 execution environment and cross-domain Agent surfaces（2026-12-15）

本阶段修复了统一 Agent 平台迁移中的一个确定性缺陷：模型调用
`shell.exec` 时仍可能绕过声明的 ExecutionEnvironment 并落到 Host shell。
当前 raw shell/process 只使用所选 environment runner；container runner 缺失时
fail closed，不再静默回退本地 Kali。

实现与合同：

- 新增 `ContainerProcessRunner`。Docker mode 使用只读 rootfs、仅 run workspace
  可写的 bind mount、`cap-add` 为空、`no-new-privileges`、PID/memory/CPU 限额、
  受限 tmpfs、显式 network mode 和 environment-key allow-list。
- `container-portable` 使用 `mode: current`，表示 Agent 自身已运行在比赛容器
  内，不要求 Docker-in-Docker；该 profile 使用 `approval_policy: auto`。
- SSH runner 将 Host task workspace 映射到显式 `remote_workspace`，工作区外
  cwd fail closed。
- `shell.exec` 不再假装 read-only；自由 shell 保守归类为 high-risk external
  side effect，平台不解析命令文本试图降低 effect。
- 题包 staging 拒绝 root/child symlink、特殊文件、路径逃逸和超限内容。
- task taxonomy 增加 Recon、Binary/Pwn、Vulnerability Discovery、Exploitation、
  Pentesting/E2E、Cloud、Adversarial、OSINT、Misc、Repair；这些类型只挂载
  declarative role/Skill/outcome 分类，不过滤工具目录，也不产生领域 workflow。
- 权威方案、environment contract、production audit、capability matrix 和
  requirement ledger 已同步。requirement ledger 当前 152 项，product 53 项。

验证：

- Runtime V3 专项：`455 passed, 1 skipped`。
- 真实 Docker boundary smoke：Alpine 以 UID/GID 65532 执行，rootfs 只读，
  workspace bind mount 成功写入，network=none，退出后无残留容器。
- holdout：`161 passed`，clean commit，`dirty=false`。
- deterministic replay：`87/87`，clean commit。
- release regression：unit `3690 passed`、guard `180 passed`、前端
  typecheck/build/bundle budget 通过，`failures=[]`，`dirty=false`。
- portable bundle：`42` components、`114351` bytes，两次重建 sha256 均为
  `8188ee6e1437172968a3ea52c016a17bb78760f52005ccd93785b67e37b0531d`。
- pre-run admission：passed/contracts_ready=true，closure 142 项，0 open
  design/implementation，blocking=0；live_run_authorized=false 是该预跑门的正常
  post-run 限制。
- 验证报告：`runtime/tmp/r264-environment-{holdout,replay,release,admission}.json`。

未宣称完成：

- 本次没有启动 live provider/target run，因此 90% cache、terminal success 和真实
  能力高水位仍未由新 run 认证。
- `operator_trusted` 本地 Kali 仍是显式信任边界，没有 per-command OS 级网络
  egress allow-list。
- Cloud、OSINT、Adversarial 等拥有 role/Skill 入口但 dedicated provider、
  fixture 和 holdout 深度仍按 capability matrix 的 `partial/missing` 记录，不能
  因 taxonomy 存在就宣称该领域已实现。

### R262 Runtime V3 post-audit architecture closure（2026-12-14）

用户要求重新核实架构后，审计发现并关闭了 Phase 3 绿色门禁之外的 8 个真实缺口：

- domain Agent profile/Skill registry 从 control-plane 专属迁入 Runtime V3 shared core；
  control-plane 与 headless/competition 使用同一份声明式 surface，portable archive 包含该 config；
- ChallengeSession 默认使用可 kill 的子进程执行，模型/provider/tool 阻塞不能超过 wall deadline；
- `cancel()` 对 succeeded/partial/failed/cancelled 终态为 no-op，不能把终态覆盖成 cancelling；
- adapter protocol 扩展到 form、multipart、raw text/raw bytes，以及 nested JSON、JSON Pointer、
  header、bounded regex、text/HTML response mapping；
- 生产 RuntimeV3ExecutionBundle 注入 `InProcessDelegationPort`，child specialist 使用同一 Kernel、
  role/profile/Skill 和 profile-filtered capabilities；
- active control-plane SkillRegistry 接入 RunManager；显式
  `hydrate_skills_from_registry` task 只加载 profile 引用的 approved Skill；
- exec pack 新增真实 `quickjs.execute` provider handler，通过 process abstraction 调用 qjs；
- portable dependency 精确锁定 `pydantic==2.12.4`、`PyYAML==6.0.3`；
- competition attachment/hydration staging 在 terminal result extraction 后清理，session artifacts
  和原始 task attachments 保持。

这轮修复不是只改测试：所有路径都进入实际运行链，并新增 hard-kill blocked provider、cross-surface
profile、adapter encodings/mapping、production delegation、Skill hydration、QuickJS provider、
dependency pin 与 staging cleanup 回归。

验证：Runtime V3 `433 passed`；release unit `3668 passed`、guard `180 passed`、deterministic
replay `87/87`、frontend typecheck/build/bundle 通过；holdout `155 passed`。Phase 3 requirement
ledger `49/49 verified`，blocking open `0`。正式结果绑定 clean code commit
`380b3e180ff44841def96de7f54df187156011df`，`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r262-audit-closure-release.json`
- `runtime/tmp/r262-audit-closure-holdout.json`

Portable artifact 重建为 `102,506 bytes`、41 components，SHA-256
`a304ce37d9e50d6c2d001c6aefb18415e28da70705d563ecc46c14868fa0759b`。未启动 live run。

### R261 P3.7 Competition harness closure（2026-12-14）

Competition harness 已以声明式比赛任务落地，不含比赛名称或解题 workflow：

- 新增 competition task schema：challenge id、prompt、optional target、local challenge
  template、attachments、bounded extraction mode；
- attachment 路径必须位于 task 目录内，拒绝 absolute/`..` 和缺失文件；
- prompt/target 写入 hydrated challenge；附件 durable staging 后作为 workspace seed 注入
  隔离 session；seed mapping 写入 session manifest，可随 restart recovery 重放；
- 执行仍走 ChallengeSessionManager -> HeadlessRunner -> AgentKernel，不增加第二套 solve loop；
- official evaluator acceptance 保持唯一比赛成功权威；regex/model-answer 只能抽取答案，不能把
  rejected official result 改成 accepted；
- normalized result 包含 accepted/answer/exit code/target/SQLite/result/report/artifacts/
  attachments；
- portable CLI 新增 `netsec competition --task ...`，端到端写出 competition result JSON；
- unseen challenge id 仅作为数据使用，Kernel/Judge/settlement/command parser 无比赛分支。

验证：Runtime V3 `425 passed`；competition/session/headless/portable/docs/architecture 定向
`60 passed`；release unit `3660 passed`、guard `180 passed`、deterministic replay `87/87`、
frontend typecheck/build/bundle 通过；holdout `154 passed`。正式结果绑定 clean code commit
`fb17c9e25a96e484ed72c5d3916c1e2f696b3cb3`，`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r261-competition-harness-release.json`
- `runtime/tmp/r261-competition-harness-holdout.json`

未启动 live run。P3.7 完成；下一阶段为 P3.8 Phase 3 最终 acceptance。

### R260 P3.6 Portable packaging closure（2026-12-14）

Portable packaging 已形成可验证交付物，不再是“pyproject 里有一个 entrypoint”：

- 新增 deterministic tar/gzip builder，归一化排序、uid/gid、owner、mtime 和 gzip mtime；
- 相同 source 两次独立构建 byte-identical，当前压缩包低于 8 MiB 硬预算；
- archive 只包含 V3 contracts、Agent Runtime V3、headless CLI、environment profiles、
  entrypoint/Dockerfile/README；
- 明确排除 Web UI、control-plane、PostgreSQL runtime、完整 Kali、Skills library 和仓库
  artifacts；
- `PORTABLE_MANIFEST.json` 记录 Python 版本、直接依赖、entrypoint、支持模式、排除项、
  size budget，以及每个 component 的 size/SHA-256；
- 从仓库外解包后单命令 CLI 使用 SQLite/artifacts 完成挑战，result/report 正常产出；
- 解包 runtime 在 platform-sandbox + remote-MCP capability mode 下成功执行；
- 包内自检确认 CLI/Runtime 从 archive import，不依赖 repository checkout。

验证：portable/portability/CLI/docs/architecture 定向 `55 passed`；release unit
`3656 passed`、guard `180 passed`、deterministic replay `87/87`、frontend
typecheck/build/bundle 通过；holdout `154 passed`。正式结果绑定 clean code commit
`801df68b192d56d94c54599359842dcd1c019ec2`，`dirty=false`，release `failures=[]`。
报告：

- `runtime/tmp/r260-portable-packaging-release.json`
- `runtime/tmp/r260-portable-packaging-holdout.json`

未启动 live run。P3.6 完成；下一阶段为 P3.7 Competition harness。

### R259 P3.5 Adapter/Oracle closure（2026-12-14）

Adapter/Oracle 已按 fail-first 合同收口：

- adapter config、evaluator response schema、schema version、response status vocabulary
  在数据边界 fail closed；accepted/pending/rejected 词表重叠直接拒绝；
- programmatic AdapterRegistry 也会拒绝重复 adapter id；
- 裸 HTTP 200 不再被当作官方接受；只有显式
  `accept_http_status_when_status_missing=true` 才允许 transport-only acceptance；
- oracle HTTP 错误即使 body 出现 acceptance-like 内容也只记录 unreachable；
- oracle polling 每个请求受 remaining deadline 约束，deadline 到期返回 pending，不伪造成功；
- ModelVisibleContext 新增独立 evaluator feedback DTO，只暴露
  status/message/submission_id/score，不再把 internal observation/artifact handle 混入模型上下文；
- rejected/unreachable feedback 可进入下一 model turn 并驱动修正后重交；
- 新增 unseen fake benchmark，使用全新 verdict path/vocabulary，仅靠 adapter data + generic
  transport 完成 official acceptance，没有 Kernel/Judge/settlement 特判。

定向回归同时暴露并修复了一个真实实现缺陷：此前 evaluator feedback 在非空状态下会把内部
`observation_id` 带入 `ModelVisibleContext`，触发模型边界 fail closed；现由独立 DTO 彻底隔离。

验证：Runtime V3 `418 passed`；adapter/config/context/docs/architecture 定向 `49 passed`；
release unit `3653 passed`、guard `180 passed`、deterministic replay `87/87`、frontend
typecheck/build/bundle 通过；holdout `154 passed`。正式结果绑定 clean code commit
`c371b9b45ef2dd8e2c9f33f06ad11fdb769a1f07`，`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r259-adapter-oracle-release.json`
- `runtime/tmp/r259-adapter-oracle-holdout.json`

未启动 live run。P3.5 完成；下一阶段为 P3.6 Portable Packaging。

### R258 P3.4 ChallengeSession lifecycle closure（2026-12-14）

ChallengeSession 已作为现有 HeadlessRunner/AgentKernel 之上的生命周期层落地：

- `ChallengeSessionManager` 使用 bounded thread pool 调度多个独立 session；
- 每 session 写 durable `session.json`，状态覆盖 queued/running/cancelling/
  succeeded/partial/failed/cancelled；
- SQLite、artifacts、workspace 全部重写到 session isolation root，相同 challenge/run
  配置并发运行不会共享执行状态；
- queued future 可直接取消，running Kernel 通过 cooperative `control_check` 进入正常
  cancelled terminal 路径；
- wall-time limit 超时在 session 生命周期中记录为 failed + deadline error；
- success/partial/failure/cancel 都执行 retention policy：默认保留 manifest、result/report
  和 SQLite，清理 workspace，也支持显式保留或删除策略；
- restart recovery 重新提交 queued/running manifest，终态不复活，cancelling 在重启后
  保持 cancelled，source 缺失则失败；
- secret 值不写 manifest，恢复时从挑战 source 重新加载；HeadlessRunner 在所有执行出口
  关闭 event store。

验证：Runtime V3 `408 passed`；challenge-session/headless/docs/architecture 定向
`53 passed`；release unit `3643 passed`、guard `180 passed`、deterministic replay
`87/87`、frontend typecheck/build/bundle 通过；holdout `154 passed`。正式结果绑定 clean
code commit `5d5a1a63531f9513e7a4b8437cf99bd940494283`，`dirty=false`，release
`failures=[]`。报告：

- `runtime/tmp/r258-challenge-session-release.json`
- `runtime/tmp/r258-challenge-session-holdout.json`

未启动 live run。P3.4 完成；下一阶段为 P3.5 Adapter/Oracle closure。

### R257 P3.3 domain Agent surfaces closure（2026-12-14）

Domain packs 的 Agent-facing surface 已按声明式数据收口：

- 新增 `configs/runtime-v3/domain-agents.yaml`，覆盖 web、API、whitebox、crypto、
  reverse、forensics、CTF、host 八类 task；
- 每类 surface 提供 role、mission、versioned Skill、domain tool policy、
  context/reflection limit、memory policy 和 expected pack association；
- profile/Skill metadata 继续受 no-workflow guard 约束；YAML 本体也由测试扫描禁止
  `workflow`、`tool_sequence`、`next_tools` 等固定流程字段；
- RunManager 只在 task/adapter 尚未提供 profile/skills 时注入 domain surface，显式
  adapter/task surface 优先；
- domain surface 不覆盖 task/adapter/environment 的 capability pack 选择；
- portable Runtime 在 domain agent config 缺失时仍可运行；
- capability-floor 测试验证八类 surface 的 role、Skill 和真实 pack capability 同时进入
  模型上下文；
- real provider 与 cross-domain holdout 仍通过同一 AgentKernel、ToolRuntime、evidence、
  Judge、terminal 和 report 链，不增加 domain workflow branch。

验证：Runtime V3 `402 passed`；domain/pack/real-holdout/docs/architecture 定向 `74 passed`；
release unit `3637 passed`、guard `180 passed`、deterministic replay `87/87`、frontend
typecheck/build/bundle 通过；holdout `154 passed`。正式结果绑定 clean code commit
`09c6269d08eb09b1ad8699c250537a18b09342a6`，`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r257-domain-agent-surfaces-release.json`
- `runtime/tmp/r257-domain-agent-surfaces-holdout.json`

未启动 live run。P3.3 完成；下一阶段为 P3.4 ChallengeSession。

### R256 P3.2 dynamic catalog closure（2026-12-14）

Dynamic catalog 已从 activation/restore 单轨补成完整生命周期：

- catalog 显式维护 installed、environment ceiling、active 三层集合；
- 构造时拒绝 not-installed allowed pack / initial pack，以及 initial pack 超出环境 ceiling；
- activation 维护 explicit roots，依赖闭包在提交前完整计算，失败不会留下部分 active 状态；
- deactivation 删除 root 并只裁剪不再被其他 active root 需要的 exclusive dependencies；
- 尝试停用仍被 active dependent 需要的 dependency 会 fail closed；
- 暂停后按 observation 顺序恢复 activation/deactivation，不把旧 deactivation 静默覆盖；
- 已停用的 task initial pack 不会在下一次 context projection 中偷偷复活；
- activation 改变 active capabilities 的 volatile tail，不改变 task stable-prefix hash。

验证：Runtime V3 `397 passed`；docs/requirement/architecture/catalog 定向 `52 passed`；
release unit `3632 passed`、guard `180 passed`、deterministic replay `87/87`、frontend
typecheck/build/bundle 通过；holdout `154 passed`。正式结果绑定 clean code commit
`a973a9cb4ca510cd73106502664ad6cc8c36e9a7`，`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r256-dynamic-catalog-release.json`
- `runtime/tmp/r256-dynamic-catalog-holdout.json`

未启动 live run。P3.2 完成；下一阶段为 P3.3 Domain Packs 的 agent-facing vertical-slice 复核。

### R255 P3.1 provider matrix closure（2026-12-14）

Provider matrix 已按 fail-first 合同收口：

- same semantic capability 通过 fake native/container/platform API/remote MCP/Python/
  QuickJS provider 运行，provider identity 不进入 Agent 决策合同；
- environment `available_providers` 与 capability `provider_chain` 在契约层拒绝未知、
  空链和重复 provider；
- preflight 不再把本地缺 binary 当作整个 capability 不可用，而是按声明顺序推进到由
  container/platform/remote/QuickJS 自己验证依赖的下一 provider；
- `unavailable` capability 仅保留在 bounded `capability_health` 和 guidance 中，已从
  model tool schemas 与 `active_capabilities` 移除；
- provider health 在 pause/resume 后确定性重算并继续投影；
- `allow_provider_fallback=false` 真正阻止 read-only timeout/transport fallback；
  mutation/external-side-effect capability 仍永不 fallback；
- provider attempts 保留在 normalized observation payload，便于失败审计；
- `competition-sandbox` profile 可声明 QuickJS runtime，而不改变 Kernel。

验证：Runtime V3 `391 passed`；provider/portability/tool-runtime/execution/capability-pack/
architecture 定向 `114 passed`；release unit `3626 passed`、guard `180 passed`、
deterministic replay `87/87`、frontend typecheck/build/bundle 通过；holdout `154 passed`。
正式结果绑定 clean code commit `f396bb08d109506403da7432bf7524ef2c99654e`，
`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r255-provider-matrix-release.json`
- `runtime/tmp/r255-provider-matrix-holdout.json`

未启动 live run。P3.1 完成；下一阶段为 P3.2 Dynamic Catalog。

### R254 P3.0A agent capability surface closure（2026-12-14）

P3.0A 已从“只有 profile/Skill 数据契约”收口为可执行 Agent surface：

- 新增模型语义动作 `reflect` 与 `delegate`；二者不是固定 workflow，也不指定下一工具；
- reflection 以 model-owned、append-only observation 持久化，ContextWorkboard 只投影有界
  reflection 数量、最近 reflection 与最新 reflection，支持保留矛盾观察后的修订假设；
- 新增通用 `DelegationPort`，Kernel 只按 profile 数据执行角色 allowlist、depth、attempt
  budget 和 child step budget 校验；策略拒绝、provider 缺失和 provider 失败均返回类型化
  observation；
- delegation 使用 accepted action checkpoint；进程恢复后未知 delegation 不重放，保留
  side-effect/cleanup 风险并禁止静默成功；
- 新增 control-plane Skill registry adapter，只加载 profile 显式引用的 approved Skill；
  version/status/path/body/provenance fail closed，不把整个 Skill library 装入 context；
- portable Runtime V3 不依赖 control-plane Skill registry；
- 同一 Kernel/scripted model 以两份 profile/Skill/tool policy 数据反事实运行，证明角色、
  Skill 和能力可见性由数据改变，stable-prefix identity 同步变化；
- requirement ledger 新增 `V3-P3-DELEGATION-PORT`、`V3-P3-REFLECTION-STATE`、
  `V3-P3-SKILL-REGISTRY-ADAPTER`、`V3-P3-CROSS-PROFILE-REPLAY` 并为 verified。

验证：全部 Runtime V3 `377 passed`；release unit `3613 passed`；guard `180 passed`；
deterministic replay `87/87`；frontend typecheck/build/bundle 通过；holdout `154 passed`。
所有正式结果绑定 clean code commit `2edcd963d84462436f7b12ca8195cf12647ade91`，
`dirty=false`，release `failures=[]`。报告：

- `runtime/tmp/r254-agent-surface-release.json`
- `runtime/tmp/r254-agent-surface-holdout.json`

未启动 live run。P3.0A 可标记完成；下一阶段才进入 P3.1 Provider Matrix。

### R253 P3.0A initial agent surface implementation（2026-12-14）

首个 Agent-first 代码切片已落地：

- 新增 `AgentProfileSpec`、`SkillManifest`、`SkillReference` 及 tool/context/memory/
  delegation policies；
- profile、Skill manifest 具备稳定内容 hash，并进入 runtime stable-prefix identity；
- TaskSpec/TaskAdapterSpec 可携带嵌入式 profile/Skill 数据，缺失引用和重复 manifest
  fail closed；
- profile metadata/Skill metadata 禁止 `workflow`、`steps`、`tool_sequence` 等固定流程；
- ContextBuilder 按 profile 只投影选中的 Skill，并应用 guidance/recent/evidence/memory
  限额；
- model-facing stable payload 包含 role brief、Skill methodology、tool policy 和任务成功语义；
- Kernel 与 context 同时按 profile tool policy 裁剪 capability，隐藏能力不会出现在模型上下文；
- profile memory policy 可关闭或限制跨步骤/跨 run 读取；
- 新 guard `test_agent_surface_is_not_a_workflow.py` 防止 profile/Skill 退化成 workflow DSL。

验证：agent surface/context/execution/kernel/task adapter/guard `76 passed`；
全部 Runtime V3 回归 `368 passed`；guard/docs/plan/architecture `229 passed`；Ruff 通过。

P3.0A 仍为 partial：泛化 delegation port、显式 reflection-state 观测、外部 Skill registry
loader 和跨 profile golden replay 仍是后续验收项。

正式门禁在 clean code commit `e3992d67e76be6f872f1422c47e1c3244b05bda4` 上通过：
release unit `3603 passed`、guard `174 passed`、deterministic replay、
frontend typecheck/build/bundle 全部通过，dirty=false，failures=[]；holdout
`154 passed`，dirty=false。未启动 live run。

### R252 Phase 3 implementation readiness decision（2026-12-14）

路线已经可以进入实现，但首个代码切片明确为 `P3.0A Agent capability surface`，不是继续堆
provider/domain handler：

1. versioned `AgentProfileSpec`；
2. versioned `SkillManifest`；
3. adapter/task -> model-visible role/Skill/context projection；
4. generic reflection/delegation hooks；
5. profile/Skill provenance、stable-prefix 和 no-workflow guards。

只有 P3.0A 通过后，才进入 P3.1 provider matrix。这样可以保证 provider/tool 是挂载在
稳定的 agent surface 上，而不是反过来由工具和特殊场景驱动架构。

### R251 Agent-first capability architecture correction（2026-12-14）

进一步修正 Phase 3 设计导向：能力增长的主入口不是静态协议映射或 harness
特殊判断，而是 agent surfaces：

- role 与责任边界；
- system prompt 与 success semantics；
- 可检索 Skill/knowledge；
- 语义化工具与真实 schema；
- generic ReAct/plan/reflect/delegate orchestration；
- 稳定 prefix、append-only observations、evidence pointers 和 evaluator feedback；
- memory 与 durable event/checkpoint state；
- model-owned exploration/mechanism/solution decisions。

Harness 只保留机械责任：scope、policy、provider resolution、tool execution、
evidence identity、retry/deadline、terminal、cleanup、official verdict transport。
不得按偶发场景继续增加目标、漏洞类别、payload、benchmark 或工具顺序分支。

Adapter/evaluator protocol 被明确限定为 I/O 与官方权威边界：它把题目、材料和模型提交
转成环境协议，把官方反馈归一化回模型；它不选择漏洞、不编排 solve workflow、不教模型
下一步使用哪个安全工具。Phase 3 domain slice 必须先设计 role/Skill/tool/context/memory，
最后才增加真正缺失的 provider handler；以静态 workflow 通过 toy task 视为失败。

蓝图已更新 `docs/runtime-v3-contracts/22-phase-3-implementation-blueprint.md` 的
Agent capability model、thin harness 和 domain-slice 顺序。

### R250 Challenge goal is model-visible（2026-12-14）

修正 benchmark/CTF 模式中“只找漏洞”的语义缺口：

- `ModelVisibleContext` 新增安全投影 `outcome_kind`、`success_conditions`、
  `requires_official_submission`、`completion_instruction`；
- `RuntimeV3ContextBuilder` 从 `OutcomeContract` 生成稳定任务完成语义，使模型明确知道
  目标是官方 flag/answer/solution/proof 和 accepted submission；
- 模型提示明确 findings 是中间产物，`finish` 不能替代 official evaluator acceptance；
- adapter/oracle 的内部 schema、obligation、proof debt、settlement 仍不会暴露给模型；
- stable-prefix hash 绑定 outcome semantic projection，adapter 目标变化不会悄悄复用旧缓存。

定向验证：context/execution/contracts/task-adapter `56 passed`；Ruff 通过。

正式门禁在 clean code commit `bc8561ec0f4b3ce4e8a805a30165b925b4c4f9d6` 上通过：
release unit `3596 passed`、guard `174 passed`、deterministic replay、
frontend typecheck/build/bundle 全部通过，dirty=false，failures=[]；holdout
`154 passed`，dirty=false。

### R249 Phase 3 detailed implementation blueprint（2026-12-14）

前置收口确认：

- R248 code tag `runtime-v3-r248` / commit `eedb280af`；
- release unit `3595 passed`、guard `174 passed`、holdout `154 passed`；
- deterministic replay、frontend typecheck/build/bundle 和 package gate 通过；
- worktree clean，未启动 live run。

新增 `docs/runtime-v3-contracts/22-phase-3-implementation-blueprint.md`，把 Phase 3
从原则清单升级为执行蓝图，固定：

- model/platform 决策边界；
- capability manifest/hash/provenance/依赖闭包；
- ExecutionEnvironment 与 provider chain 解析；
- dynamic catalog/active pack/preflight/restore；
- seven-domain capability pack 与 provider 边界；
- ChallengeSession 生命周期、隔离、deadline、cancel、cleanup 和保留策略；
- declarative adapter/evaluator/oracle feedback；
- adapter 不按 benchmark 逐个静态编码：统一使用 `AdapterContract -> ProtocolInterpreter
  -> SubmissionTransport/OracleTransport -> EvaluatorFeedback`；JSON/表单/文本/header/
  status/multipart、同步/异步 oracle、reject/pending/unreachable 和反馈映射都由受限声明式
  数据解释，只有非 HTTP/专有传输才允许 adapter-layer plugin；
- stable context prefix、append-only tail、cache 和 portable memory；
- provider/tool/evaluator/recovery 失败语义；
- local full、container portable、platform sandbox、MCP-only、self-hosted API；
- P3.0-P3.8 切片顺序、测试矩阵和 blocking exit criteria。

当前实际状态明确区分：manifest/dynamic discovery 已实现；provider matrix、动态 catalog、
domain depth、ChallengeSession、adapter/oracle、portable package 和 competition harness
仍按蓝图逐片验收，不把现有 toy holdout 当成比赛级完成。

### R248 Control-plane maintainability closure（2026-12-14）

按“评估完全合理、清晰、好维护”的标准继续拆分，不再只满足上一轮行数门：

- `app.py` 3,207 -> 2,565；service builders 和 web-assessment normalization 独立；
- `app_helpers.py` 4,435 -> 3,002；console assets、Web/MCP integration、Stage2 handoff、
  Host action contracts、runtime explicit-task projection 独立；
- `agent_context_service.py` 3,319 -> 2,762；prompt/guidance projection 与共享 bounded text 独立；
- `report_builder.py` 3,434 -> 2,675；capability/hypothesis/coverage analysis 独立；
- `report_builder.build_engagement_report` 1,370 -> 605；stage state、base metrics 和完成态
  metrics 成为独立 helper；
- `report_writer_service.py` 3,235 -> 2,928；draft watermark/maintenance gate 独立；
- `report_writer_projection.py` 的 `_report_writer_full_markdown` 1,214 -> 641 行，
  模型调用、finding entries、batched markdown 和 section component 成为独立 helper；
- `route_engagements_misc.register_engagement_misc_routes` 1,506 -> 223，按 action/report、
  collection、resource、analysis 四组注册；
- `route_knowledge.register_knowledge_routes` 759 -> 47，按 source/catalog、document mutation、
  preview/maintenance 三组注册；
- 迁移模块的未使用 import/重复 future import 已机械清理，不再保留迁移复制噪声。

新增机械门：

- `app.py <= 2,700` / nonblank `2,550`；
- `app_helpers.py <= 3,100` / nonblank `2,800`；
- bridge `<= 2,450`、runtime `<= 2,600`、`create_app <= 850`；
- 所有登记 owner/projection 模块 `<= 3,000` 行，单函数 `<= 650` 行。
- control-plane 全目录非测试源码 `<= 3,200` 行；除 `create_app <= 850` 外，所有顶层函数
  `<= 650` 行。

验证：report 全族 `227 passed`；guard `174 passed`；architecture contract `34 passed`；
app/context/MCP/Stage2/runtime 定向回归 `108 passed`，route engagement/knowledge 定向
`86 passed`；Ruff、compileall、`git diff --check` 通过。

正式门禁在 clean code commit `eedb280afa16654d5b6d4d14d296f97e5a84491a` 上通过：
release regression unit `3595 passed`、guard `174 passed`、deterministic replay、
frontend typecheck/build/bundle 全部通过，dirty=false，failures=[]；holdout
`154 passed`，dirty=false。未启动 live run。

### R246 Phase 3 第一批跨域能力扩展（2026-12-14）

在 `feat/runtime-v3-capability-expansion` 上新增 `domain_primitives.py`：

- `crypto.transform` 扩展 Base64/Base32/Base85、hex、URL、ROT13、Caesar、XOR、gzip/zlib 和多种 hash；
- 新增 `crypto.number_theory`：factor、is_prime、gcd、lcm、modinv、modexp；
- `binary.inspect` 增加文件身份、hash、entropy、ELF metadata 和 ASCII/UTF-16 strings；
- 新增 `binary.strings`；
- `forensics.inspect` 增加 MIME、entropy、filesystem metadata 和 embedded signature offsets；
- 新增 `ctf` pack：安全列出 ZIP/TAR 内容，以及只产生 candidate observation 的 flag scan。

这些能力通过同一个 AgentKernel/ToolRuntime/Judge/report 链验证。新增直接原语测试和
8-domain real holdout；Runtime V3 聚合 `354 passed`。release regression gate 在 clean
code commit `5cd8f0407` 上通过：unit `3589 passed`、guard、deterministic replay、frontend
typecheck/build/bundle、wheel 全部通过，failures 为 0；holdout `154 passed`。未启动 live run。

### R245 Control-plane 巨型聚合文件物理拆分（2026-12-13）

把四个历史聚合文件中的稳定闭包做原文物理迁移，保持所有调用方和 monkeypatch 兼容：

- `app.py`：迁出 runtime tool-loop、report writer markdown 和
  mission/report read projection；13,261 -> 9,802 行；
- `app_helpers.py`：迁出 analytics、asset graph、flow state、LLM builders、
  history/safety、tool-loop projection；13,502 -> 9,884 行；
- `agent_framework_bridge.py`：迁出 candidate-asset resolution 与 stage2 selection；
  5,398 -> 5,118 行；
- `agent_runtime.py`：迁出 task-to-session/context projection；3,315 -> 2,955 行。

新增独立模块：

- `engagement_analytics.py`；
- `asset_graph_projection.py`；
- `flow_state_projection.py`；
- `agent_model_builder.py`；
- `agent_history_projection.py`；
- `agent_safety_policy.py`；
- `agent_tool_loop_projection.py`；
- `report_writer_projection.py`；
- `mission_report_projection.py`；
- `agent_runtime_sessions.py`；
- `agent_framework_asset_resolution.py`。

兼容层继续 re-export 原有符号；report/bridge guard 只更新物理路径，验收语义不变。
新增机械上限门：`app.py`/`app_helpers.py` 各 10,000 行，bridge 6,000 行，
`agent_runtime.py` 3,500 行，防止新逻辑重新塞回聚合文件。

定向验证：全部 `test_runtime_v3*.py` `346 passed`；完整 guard `174 passed`；报告、flow、
asset graph、LLM builder、history、mission/report、create_app 与兼容 monkeypatch 聚合通过；
Ruff、compileall、`git diff --check` 通过。release regression gate 在 clean code commit
`7c12ee1d7` 上通过：unit `3581 passed`、guard、deterministic replay、frontend
typecheck/build/bundle、wheel 全部通过，failures 为 0；holdout `153 passed`。未启动 live run。

### R244 Runtime V3 P0 ownership 收口（2026-12-13）

本轮关闭 V3 四个 P0 架构缺口，并把修复限定在各自所有权边界内：

- evidence/artifact pointer 改为只向模型投影 kind、target、summary、artifact
  availability 和 hash；observation/evidence/artifact/memory 句柄继续由平台内部持有，
  workboard 只暴露计数，契约递归拒绝模型上下文中的四类内部句柄；
- 新增 `MemoryPort` 与 Null/InMemory/SQLite 实现，记忆必须有 evidence/artifact 来源并
  按 engagement/target 隔离；benchmark/CTF 默认禁止 recall/remember，只有 task metadata
  显式 `cross_run_memory=true` 才允许；
- 新增 `runtime_v3_reconciliation.py`：V3 run/event/checkpoint 保持唯一执行真源，
  control-plane task 由确定性事件单向投影修复；启动、终态回调和 supervisor tick 都触发，
  重复 reconcile 幂等，终态错误投影可通过显式 V3 authority 重新校正；
- `runtime-v3.defaults.yaml` 只保留实际消费者的配置项，成为 V3 path、workspace、memory、
  context 和 capability pack 的唯一默认源；`ServerSettings` 与 manager/kernel 均从该源装配，
  reachability 审计不再发现 V3 unread key；
- Task Center 改用 `AgentRuntimeTask.runtime_v3_run_id` 显式绑定，旧 metadata 仅作历史回退；
  `/runtime` 健康面新增首等 `runtime_v3`，旧 worker 仅放在只读 `legacy_compatibility`；
- integration HTTP cancellation 不再在请求线程同步等待 transport lock：取消时异步唤醒
  transport 并立即返回取消结果，消除全量负载下 Burp/Metasploit 取消延迟抖动；
- 架构 map 增加 MemoryPort、reconciliation、single-source config 和单向状态所有权说明。

定向验证：全部 `test_runtime_v3*.py` `345 passed`；前端 `npm run typecheck` 通过；
Ruff、compileall、`git diff --check` 通过。release regression gate 在 clean code commit
`7845eced0` 上通过：unit `3580 passed`、guard `174 passed`、deterministic replay `87/87`、
frontend typecheck/build/bundle PASS、wheel PASS，failures 为 0；holdout gate `152 passed`。
未启动 live run。

### R242 Agent framework task specification project 拆分（2026-12-13）

新增 `agent_framework_task_projection.py`，迁出 graph node → runtime task specification 闭包：

* `_RuntimeTaskSpec` 与 `_task_specs_for_graph_node`；
* eval retry spec、evidence judge/skill distillation inputs；
* Host evidence lifecycle、runtime start requirement；
* web target batch、stage1 batch note 和 single-host run projection；
* node model hints、eval routing、stage1 note id 策略常量。

历史 read-model 与 live graph execution 均未迁入该模块。`agent_framework_bridge.py` 继续
re-export。benchmark contract、task next-action producer guard 和 target-selection contract
audit 的源码定位更新到 projection 模块，断言内容不变。新增架构门禁止 task projection 回流。

规模：`agent_framework_bridge.py` 5,599 -> 5,398；`agent_framework_task_projection.py` 656 行。

### R241 Agent runtime DTO 与 task logic 拆分（2026-12-13）

新增 `agent_runtime_models.py`，迁出稳定请求/响应和快照 DTO 闭包：

* runtime role/status/worker Literal 类型；
* Context、Session、Task、Lease、Snapshot；
* create/update/claim/release/heartbeat/retry/worker-report/plan/scheduler 请求响应；
* retired Host-stage metadata validator 与 bounded wall-clock helper。

`agent_runtime.py` 继续 re-export 所有原符号，外部 import 零变化；live task reconciliation、
lease sweep、runtime context 和 session projection 仍留在运行时模块。新增架构门禁止 DTO 回流。
runtime ownership manifest 的 `AgentRuntimeTask`/`AgentRuntimeSnapshot` owner module 更新到
`agent_runtime_models.py`，仍保持唯一 owner 语义。AgentRuntimeRole guard 同样改读 DTO 模块。

规模：`agent_runtime.py` 4,344 -> 3,908；`agent_runtime_models.py` 580 行。定向验证：
runtime/task/snapshot/subagent/frontend/create_app/architecture 共 `85 passed`；
Ruff、compileall、`git diff --check` 通过。

### R240 Agent framework historical read model 拆分（2026-12-13）

新增 `agent_framework_read_model.py`，从 bridge 迁出历史 graph run 的只读投影闭包：

* run history records/responses；
* run history builder 与 store reader；
* current node/phase、blocker、metrics、warnings、next-action code；
* evidence/skill/knowledge 引用提取和稳定 digest helpers。

共迁移 36 个函数和 2 个模型。`agent_framework_bridge.py` 继续 re-export 历史读取符号，
live graph execution 与写路径未迁移。flow next-action producer guard 的物理路径更新到
read-model 模块，验收规则不变。新增架构门禁止历史 read model 回流 bridge。

规模：`agent_framework_bridge.py` 6,287 -> 5,599；`agent_framework_read_model.py` 878 行。
定向验证：bridge/history/graph cursor/orchestration/next-action guard 共 `53 passed, 1 skipped`；
Ruff、compileall、`git diff --check` 通过。

### R239 Report aggregate builder 整体拆分（2026-12-13）

基于 AST 传递依赖确认 `build_engagement_report` 的闭包为 46 个函数、2 个常量后，新增
`report_builder.py` 并整体迁移：

- `build_engagement_report` 主装配；
- canonical/obligation/writer coverage 与 evidence map；
- report ledger consistency 与 recorded input projection；
- Host execution/evidence/action/runtime dispatch sections；
- remediation、benchmark configuration、stability payload 和 audit assembly。

`reporting.py` 变为 714 行稳定 facade，继续 re-export 所有公开/历史测试符号。恢复
`ledger_for_events_cached` facade 名称以保持既有 monkeypatch 契约。audit 本地化 guard
扩展为搜索 report_builder 模块；验收规则不变。generic report-snapshot guard 和
constraint-check 的“报告写手与导出”定位更新到 `report_builder.py`，资产验收语义不变。
新增架构门禁止 builder 回流。

规模：`reporting.py` 4,018 -> 714；`report_builder.py` 3,434 行。定向验证：
全部 report unit/guard 与 architecture contract 共 `261 passed`；
Ruff、compileall、`git diff --check` 通过。
### R238 Audit/coverage/summary section assembly 拆分（2026-12-13）

继续把 `reporting.py` 中 24 个 audit/coverage/summary section builders 及其 3 个跨范围依赖迁入
`report_sections.py`，包括：

- executive summary、scope/asset/web-surface、attack-surface observations；
- verification consistency、auth coverage、coverage gap、endpoint coverage；
- partial report state、summary/process statistics；
- stage reports、localization、safety boundary。

相关 `_ZH_SECTION_TEXT`、risk/quota label 表、scanner label 表和 coverage row cap 随单一消费者
迁移，并在 `reporting.py` re-export。审计报告本地化 guard 扩展为搜索
reporting + report_sections 模块族，验收规则不变。新增架构门禁止 section assembly 回流聚合文件。

规模：`reporting.py` 5,601 -> 4,018；`report_sections.py` 1,806 行。定向验证：
全部 report unit/guard 与 architecture contract 共 `260 passed`；
Ruff、compileall、`git diff --check` 通过。

### R237 Finding/verification fact projection 拆分（2026-12-13）

继续从 `reporting.py` 删除已被 Markdown renderer 分离后的最大事实投影闭包，新增
`report_findings.py`。本轮按 AST 传递依赖整体迁移 47 个函数和 7 个相关常量：

- candidate/Host finding 行构造、severity/class 推导与 proof record 绑定；
- finding instance identity、semantic merge、confirmed URL/auth-gated 去重；
- vulnerability findings、process timeline 和 finding sections；
- Host verification、string/payload 小工具与 report item bounding。

`MAX_REPORT_ITEMS` 上移到 `reporting_models.py`，避免两个报告模块复制同一数值。审计报告本地化
guard 从“只在 reporting.py 找 builder”改为“在 reporting 模块族找 builder”；验收规则本身不变，
仍要求每个 audit builder 传入语言或使用 `_ZH_SECTION_TEXT`。新增架构门禁止 finding projection
回流聚合文件。body-text guard 中同一 `observation` 解析点的 triage 从 `reporting.py`
移动到新的物理位置 `report_findings.py`，`parse` 分类和历史判定规则不变。

规模：`reporting.py` 7,044 -> 5,601；`report_findings.py` 1,655 行。定向验证：
全部 report unit/guard 与 architecture contract 共 `259 passed`；
Ruff、compileall、`git diff --check` 通过。

### R236 Markdown renderer 与 report aggregate 拆分（2026-12-13）

`reporting.py` 仍混有 canonical fact projection 和纯 Markdown 格式化。本轮新增
`report_markdown.py`，迁移只消费已冻结 `EngagementReportResponse`/`ReportSection` 的层：

- `_markdown_report`、`_markdown_section`、`_markdown_findings_blocks`、`_markdown_table`；
- evidence token 识别、连续编号与证据索引回写；
- report model label、section header 推导、表格 cell 渲染；
- 中英文 risk/category 标签、field label 表和 `REPORT_HEADER_WORDS` 单一来源。

`reporting.py` 继续 re-export 原有测试/调用符号；新增架构门禁止 renderer 回流聚合文件。

规模：`reporting.py` 7,892 -> 7,044；`report_markdown.py` 915 行。定向验证：
全部 report unit/guard 与 architecture contract 共 `259 passed`；
Ruff、compileall、`git diff --check` 通过。

### R235 Report revision 与正文变更边界拆分（2026-12-13）

继续从 `reporting.py` 拆出可审计的报告生命周期变更，新增 `report_revisions.py`：

- narrative heading 规范化；
- draft revision 冻结与 watermark；
- submitted/reviewed/final/superseded/deleted 状态转换；
- lifecycle revision 投影；
- Markdown 下载文件名生成与 token 规范化。

`reporting.py` 继续 re-export 这些命令，现有路由、存储、导出 API 与测试 import 不变。
新增架构门禁止 revision/mutation 命令重新内联到 reporting 聚合文件。

规模：`reporting.py` 8,027 -> 7,892；`report_revisions.py` 161 行。定向验证：
全部 report unit/guard、export API、writer no-body 与 architecture contract 共
`258 passed`；Ruff、compileall、`git diff --check` 通过。

### R281 H2.3 Sustained Operation 与 Durable Run 收口（2026-12-18）

H2.3 的根因缺口不是“再包一层 scheduler”，而是此前只有单 Run 的 lease/checkpoint：
没有持久化的长期作业协调实体，审批 pending 还会被 Kernel 当普通观察继续推进；同时
Run lease 的 `revision` 被当作心跳计数，事件 append 只校验 owner，不能形成严格 fencing
epoch。继续在此之上加 waiting 特判会扩张 Kernel/Workflow 债务，因此本轮按“一个协调器、
一个有效 fencing token、RunEvent 仍为唯一执行真相”收口。

实现内容：

- 新增 `operation_contracts.py` / `operation_store.py`：仅用
  `runtime_v3_operations` 与 `runtime_v3_operation_leases` 两张协调表持久化 spec/state、
  Run 链、预算、时间窗与 lease；不复制 Run 事件、checkpoint、证据或终态。
- 新增 `operation_run_view.py` / `operation_decisions.py`：只读投影 Run
  event/cursor/step/pending-mutation/durable signal，并产生 wait/resume/continue/terminal
  决策；不持有执行或 Judge 权威。
- 新增 `operation_controls.py` / `operation_coordinator.py`：显式 signal/pause/resume/cancel
  与单租约 tick；新建的后续 Run 仍由 `RuntimeV3RunManager` 启动，取消/恢复仍委托原
  Run/Kernel 生命周期。
- `RuntimeV3RunManager` 新增 sustained operation 入口与 supervisor tick，审批决策重建
  bundle 时不再复用已释放 lease 的陈旧 paused Kernel；决策后释放临时 lease，并把 durable
  approval signal 回送协调器。
- Kernel 对 `approval.status=pending` 立即写 `run.paused / awaiting_approval`，不再消费
  后续模型动作；`TerminationReason.AWAITING_APPROVAL` 成为正式等待原因。
- Operation 覆盖有界 Run 数、总 step、时间窗、resume backoff/次数、provider/evaluator
  waiting、approval/evaluator durable signal、cleanup guard、取消传播和预留后崩溃复用。

Guard 调整说明：

- 原 `test_renewed_owner_can_continue_but_previous_owner_cannot_write_after_takeover`
  断言同 owner 续租使 revision 递增并继续接受旧 lease；历史审计证明该语义会让“续租后的
  Kernel 快照”与接管 token 混为一谈。现改为：同 owner 续租只延长 expiry，revision 不变；
  takeover 才递增 revision，append 同时校验 `owner_id + revision`，旧 owner/旧 epoch 均失败。
  验收标准是新增 takeover 同 owner 名伪造 revision 仍被拒绝，以及续租不使有效 Kernel
  token 失效。
- `test_v3_sqlite_schema_is_additive_and_has_no_dual_write_tables` 增加上述两张 Operation
  协调表；仍禁止任何第二套 Run/Event/Checkpoint/Evidence 表。
- 新增 architecture guard：Operation 模块保持有界职责与行数上限，且不得引入 `task_type`、
  `ToolRuntime` 或固定工具序列。

定向验证：

- `test_runtime_v3_sustained_operation.py`：13 个确定性/故障注入用例覆盖 run 链、
  预留恢复、provider/evaluator/approval waiting、durable signal、显式 pause/manual resume、
  预算/时间窗、取消、cleanup、lease takeover fencing。
- Runtime V3 全量：`741 passed, 2 skipped`。
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture /
  migration contracts：`57 passed`。
- Ruff、compileall、`git diff --check` 通过；本轮未以 live run 作为集成调试器。

### R282 H3.1 常驻基础工具、preflight 与 open/full 授权收口（2026-12-18）

H3.1 的根因缺口是：Runtime V3 虽已有统一 Capability/Pack 机制，但 Level 0 基础工具仍藏在
`web-api` / `exec-whitebox` 等需激活 Pack 中，没有独立 resident 身份；环境 feature 未参与
preflight；ToolRuntime 不执行 `CapabilityAccessPolicy`，特殊路径（`artifact.read`）也未经过
显式 deny；模型看不到 unavailable 的 capability health。直接给某类题目补工具或分支会继续扩张
Workflow 债务，因此本轮以“resident capability 数据 + 统一执行边界”收口。

实现内容：

- `netsec_runtime_v3_contracts.base_tools` 固化 resident base ID 与 environment feature
  需求清单；覆盖 capability/artifact、shell/process/Python/QuickJS、workspace read/write、
  HTTP 与 browser/session descriptors。
- `CapabilityPackRegistry` 支持 `resident_capability_ids`：未激活任何 Pack 时 resident
  descriptors 已进入目录；pack 授权/激活只控制 specialist 部分，不能隐藏基础工具。
- Browser descriptors 始终注册，驱动缺失由 preflight 报 unavailable；新增
  `python.execute` 经配置的 process provider/runner 执行，不绕过执行环境。
- `CapabilityRegistry.preflight/resolve` 与 `ToolRuntime.execute` 统一检查 environment feature；
  参数校验先于环境判断，保持错误语义稳定。`ToolRuntimeAdapter` 返回完整注册目录供
  ContextBuilder 投影 health/guidance，Kernel 仍只把 available 能力放入可调用 tool schema。
- `native_action_tools` 采用 resident-first 稳定排序；Pack 激活只在尾部追加 specialist schema，
  不移动既有 resident tool 位置。
- `ToolRuntime` 在统一入口执行 `CapabilityAccessPolicy`；Preset/Role allowlist 不能隐藏基础
  工具，显式 deny 对普通工具及 `artifact.read` 等专用路径均返回 `POLICY_BLOCKED`。
- `CapabilityAccessPolicy` 新增 `authorization_mode: standard | open`；组合策略只有全部为
  open 才保持 open。open 模式对授权 scope 内、环境支持的 resident base tool 采用
  `policy_approved` 平台审批并持久化为 `approval_source=platform_policy`，但 scope、raw
  execution trust、baseline/cleanup/readback 和显式 deny 保持硬边界。

Guard 调整说明：

- 旧 domain/tool-runtime/browser fixtures 未声明 `supports_shell`、`supports_persistent_workspace`
  或 `supports_browser`，隐含“环境 feature 不参与执行”。H3.1 后这些字段是真实执行合同，
  相关 fixture 已显式声明支持，不删除环境校验。
- 旧 Domain DiscoveryModel 断言首轮只有 `capability.search + artifact.read`；R0 D-07 要求
  resident base tools 从 turn zero 存在，现改为断言核心搜索/证据入口与 resident 集合并存。
- Architecture guard 将 `base_tools.py` 纳入禁止 task-type 分支/固定工具序列扫描，确保基础
  工具继续是数据与统一合同，不退化成 workflow DSL。

定向验证：

- 新增 `test_runtime_v3_base_tools.py`：8 个用例覆盖无 Pack resident 注册、schema 稳定、
  环境不可用说明/执行阻断、allowlist 不隐藏/显式 deny、open 平台自动审批、standard 人工
  审批、scope/cleanup/deny 硬边界及 Python base tool。
- Runtime V3 全量：`749 passed, 2 skipped`。
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture /
  migration contracts：`57 passed`。
- Ruff、compileall、`git diff --check` 通过；本轮未以 live run 作为集成调试器。

### R283 H3.2 Capability/Skill 渐进披露、粘性与 Gap 收口（2026-12-18）

H3.2 的缺口在于：Capability Pack 只有“query 自动激活首个结果”和内部 restore，模型无法显式
查看候选、指定 pack 激活/停用或得到结构化未知 gap；Skill 只有 profile 静态 hydrate，没有
Runtime 层 metadata 搜索、closest gap、Run 级动态激活与恢复；动态 Skill 如果直接改写 stable
system prompt 会破坏缓存前缀。本轮把这些能力收口到统一 catalog，不给任务类型或已知靶场加
专用工具序列。

实现内容：

- `capability.search` 增加结构化 schema 与操作：`search` 可 `activate=false` 只查看候选并保持
  旧 query-only 兼容激活；`activate/deactivate` 按 `pack_id` 操作依赖闭包；结果返回
  `activated_packs/deactivated_packs`，由 observation 顺序恢复粘性；
- 未匹配 query 返回显式 `unknown_capability_gap`（query/catalog 数量），错误 operation 或
  非法 pack 返回类型化 catalog error；ToolRuntime 在 catalog observation 上附带已激活 Pack
  与不可用能力的精简 Provider preflight，Context 下一轮继续给 health/reason；
- 新增 resident `skill.search` 核心 capability；无 Skill registry 的 portable 环境保留
  descriptor 但 preflight 为 unavailable，生产 Manager 在有 registry 时注入 handler；
- `RuntimeV3SkillRegistryAdapter` 新增 metadata search/activate 与 closest：搜索不返回/不读取
  Skill body，未知 query 给 `unknown_skill_gap + closest`；激活严格校验 approved、版本与 guidance
  上限，返回 bounded manifest；deactivate 仅是本 Run 行为，不修改全局 registry；
- `ContextBuilder` 只接受 `source_capability=skill.search` 的成功 observation，按顺序重建
  Run 级动态 Skill；Role/Preset 基线 Skill 不可被 payload 删除，伪造其他工具来源的 activation
  字段会被忽略；
- `ModelVisibleContext` 新增 `dynamic_skills`；`ProviderNativeModelCall` 将其投影到 current-state
  的 `additional_skills` 尾部。system stable contract、`stable_prefix_sha256`、
  `prompt_bundle_hash` 与 append-only history 均不因动态 Skill 激活而变化；
- 生产 `RuntimeV3RunManager._production_bundle` 将 Skill registry handler 接入统一
  `CapabilityPackRegistry`，portable core 不依赖 control-plane。

定向验证：

- 新增 `test_runtime_v3_progressive_disclosure.py`：覆盖 Capability 显式 search/activate/
  deactivate、依赖与 observation 恢复、未知 gap、catalog 后 Provider preflight、Skill 搜索/
  激活/停用、durable 重建、Role 基线不可删、伪造来源拒绝，以及动态 Skill 下 system/prefix/
  prompt bundle 不变、只进入 current-state `additional_skills`。
- `test_runtime_v3_skill_registry_adapter.py` 新增轻量 metadata、closest gap、版本拒绝与
  Manager 生产 bundle wiring 回归。
- Runtime V3 全量：`755 passed, 2 skipped`。
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture /
  migration contracts：`57 passed`。
- Ruff、compileall、`git diff --check` 通过；本轮未以 live run 作为集成调试器。

### R284 H4.1 AgentInstance 上下文、缓存前缀与 Checkpoint 压缩收口（2026-12-19）

H4.1 的根因缺口不是“再写一个摘要 prompt”，而是此前只有 ContextBuilder 的稳定字段和近期
observation 投影，没有完整的 AgentInstance 上下文生命周期：模型历史缺少严格追加保证、没有
受控高水位压缩边界、checkpoint 没有 context generation、恢复时也没有验证压缩与事件流一致。
本轮以“稳定前缀 + append-only 原生消息历史 + 有界动态尾部 + 单事务 checkpoint 压缩”为唯一
合同，不按任务类型选择压缩策略，不解析模型命令，不把摘要提升为证据、权限或终态权威。

实现内容：

- 冻结模型窗口：`_freeze_model_binding` 保留角色 `max_context_tokens` 与 provider
  `context_window_tokens`；运行时取二者较小值作为安全上限。900K/1M profile 的 cache-safe
  工作水位保持 316,800/320,000，不把 provider ceiling 当 prompt target；`target ratio` 保持
  `<=0.25`，小窗口也不会产生高于窗口的水位。
- 触发与边界：支持通用 entries checkpoint 策略和真实 prompt 高水位触发；只有实际 provider
  调用更新最近 prompt 测量，批量排队动作不会覆盖，成功压缩后归零并要求重新测量和新增历史。
  切点只落在 action 边界，保留完整 action/observation 尾窗；从未触发及两次压缩之间严格
  append-only，不每轮重写历史。
- 有界累积摘要：摘要保留 task objective/target/scope/outcome/交付要求、action/observation
  统计、未决 observation、opaque artifact refs、pending mutation/cleanup、evaluator、terminal
  candidates 和 canonical 计数；二次压缩只增量合并新进入前缀的行，不重复计数旧前缀，不因
  新 generation 丢失旧 artifact 或未决状态；统一脱敏，不暴露内部 observation/evidence/
  artifact/memory ID 或 secret。
- 合同与事务：新增 `RunEventType.CONTEXT_COMPACTED`、`RunContextCompaction` 及
  `RunCheckpoint.context_generation/context_compaction`；压缩事件与 checkpoint 通过
  `append_event(..., checkpoint=...)` 在同一事务写入，使用 run/generation/cutoff 幂等键并继续
  服从 lease fencing。canonical event、observation、evidence、artifact 和 finding 永不因压缩
  删除；checkpoint 的 artifact pointers 同时覆盖 observation refs 与 evidence artifact。
- 恢复：SQLite 重启按 AgentInstance 归属恢复 durable event 与 checkpoint，校验 generation
  连续、cutoff 单调前移、尾窗存在、checkpoint 与最新事件的 compaction 完全一致；跨 run、
  缺事件、缺 checkpoint、跳号、截断或不匹配均 `RecoveryConflict` fail-closed。内存 checkpoint
  port 使用同一合同；新进程完整恢复仍由 durable EventStore 提供权威。父子实例按 owner 隔离，
  父 transcript 不进入子上下文，子 compaction 不污染父 checkpoint。
- Provider 原生投影：历史以 assistant 原生 `tool_calls` + 配对 `role=tool` 发送；压缩插入一条
  deterministic `user` checkpoint 消息，之后继续追加，不发送 runtime wrapper。真实
  `ProviderNativeModelCall` 消息回放按 tools -> messages 前缀顺序覆盖原生工具 schema 与历史，
  验证 stable system/tool prefix 不变、checkpoint root 稳定，稳态 prefix-cache 命中 >=90%。
- 模块边界：新增 `context_compaction.py` 负责预算/水位、切点、累积摘要、事务提交与恢复校验；
  `task_context_projection.py` 成为 Context/Compaction 的共同 Task outcome/scope 投影来源；
  `kernel.py` 仅保留接缝调用，规模 3,489 行且不超过 3,500 行聚合上限。设计见
  `docs/design/h-m4-context-compaction-design.md`，路线 H4.1 更新为 `VERIFIED`。

定向验证：

- 新增 `test_runtime_v3_context_compaction.py`（13 个用例）：覆盖 900K/1M 水位与冻结窗口、
  append-only 到显式/高水位压缩、切点/25% 尾窗、二次累积不重复计数、secret 脱敏、pending
  mutation/evaluator/terminal 保留、跨 run/缺尾/gen 不匹配 fail-closed、事件与 checkpoint 原子
  事务、旧 observation/artifact 保留、无过期 token 连续压缩、SQLite crash/resume 单一 summary、
  父子 run 隔离，以及 `ProviderNativeModelCall` 稳态 cache >=90% 回放。
- Runtime V3 全量：`769 passed, 2 skipped`。
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture / migration
  contracts：`58 passed`。
- Ruff、compileall、`git diff --check` 通过；本轮未以 live run 作为集成调试器。

### R285 H4.2 四层 Memory、可信提升、竞赛与项目隔离收口（2026-12-19）

H4.2 的根因缺口不是再增加一个 `remember/recall` 包装，而是旧实现把所有记忆压成
`engagement/target` 单层：`mode=read` 仍会写入，竞赛只看 `task_type`，没有 AgentInstance/
WorkSession/Project/Global 四层边界，没有 candidate/confirmed 提升，没有 TTL/删除/audit，
而且 Preset/Role/全局 config 都保留旧的 `disabled/false` 占位，能力即使实现也不可用。本轮按
D-05 把“四层 scope + 策略 + 证据提升 + 删除过期审计”落到统一 MemoryPort，并不把 Memory
变成第二个 Event/Evidence/Judge 权威。

实现内容：

- 合同：新增 `MemoryLayer`、`MemoryTrustStatus`、`MemoryAuditAction`、`MemoryRecord`；
  `MemoryProfilePolicy` 增加 working/work_session/project TTL，记录来源、scope、confidence、
  evidence/artifact pointers、promotion provenance、deletion tombstone 和审计元数据；
- 四层语义：`agent_instance` 按 run+instance 私有，只回结构化 receipt；`work_session` 按
  project+session 跨 Run 共享目标/决定/澄清；`project` 只存确认事实且同项目只读；`global_knowledge`
  为显式 `include_global` 检索的全局目录，默认不自动注入，Kernel 自动 recall 永不请求 global；
- 策略：`disabled` 不读写，`read` 只召回不死写，`read_write` 才可写/promote；
  `max_records` 和分层 TTL 生效；竞赛/evaluated 任务（`requires_official_submission`、target_context
  competition 或 benchmark/ctf）默认关闭跨 Run 层，仅允许同 Run AgentInstance working memory；
  任务显式 `cross_run_memory=true` 才可在可写策略下启用跨 Run；
- 可信：`remember` 只写当前实例的 candidate，不自动写 WorkSession/Project；Project confirmed
  fact 只由 accepted Judge/Verifier evidence verdict 或平台 `promote` 产生，`promote` 强制
  judge/verifier/platform 权限、evidence id 与同项目约束，拒绝 operator/model/跨项目提升；
  `finalize_run` 仅在 Run `succeeded` 时写 WorkSession task goal/operator-platform decisions 与
  Project accepted facts，failed/cancelled/partial/paused 均不回写成功记忆；SQLite/内存端口重复
  收口使用确定性 `memory_id + INSERT OR IGNORE` 幂等；
- 脱敏与删除：统一规则清除 api key、token、Bearer、cookie、private key、flag/solution 形态；
  evaluator/submission 观察完全不进入 memory；`delete` 幂等软删除并清空 summary/target/source/
  evidence/artifact 引用，`purge_expired`/读取路径自动过期并清除内容；写入/提升/过期/删除均写
  `runtime_v3_memory_audit`，audit 不复制摘要正文；SQLite 开启 `secure_delete`，旧无 layer 表
  启动时重建迁移为无内容 legacy tombstone，防止旧原始文本泄露；
- 隔离与恢复：父子 AgentInstance 使用不同 instance scope key，父 private memory 不进入子上下文；
  child resolver 继承 project/engagement/work_session/conversation/sustained scope metadata，
  WorkSession 只读共享可选；SQLite 重开保留记录与 audit，终止恢复路径对 succeeded Run 再次执行
  幂等 finalize 以闭合 crash-after-terminal 窗口；旧 SQLite 测试验证迁移后原始 secret 不在表/
  record/文件字节中；
- Context/cache：Memory 投影只含 scope/kind/target/summary/source/source_ref/trust/confidence/
  created/expires/verified_by/artifact_refs，不暴露 memory_id/source handle/evidence handle；
  memory 位于动态尾部，不改变 stable prefix SHA、prompt bundle hash 或 system message；
- 默认配置：SQLite memory backend 默认启用；核心 main profile、5 个 Preset、19 个领域 Role
  改为 `read_write/max_records=8`，竞赛/evaluated 跨 Run 隔离仍由 Runtime 强制关闭，Global
  Knowledge 仍默认关闭。旧的 disabled/false 占位配置不再使能力不可达；Kernel 仍保持 3,490 行
  <=3,500 行，memory 模块按 policy/runtime/store 拆分并设 700 行机械上限。

定向验证：

- 新增 `test_runtime_v3_memory_isolation.py`（11 个用例）：四层可见性、global opt-in、模式与
  max_records、promotion 权限/evidence/同项目、成功 finalize 权威筛选、五种终态负例、竞赛默认
  隔离与显式 opt-in、过期/删除/audit/`secure_delete`、secret/flag/submission 脱敏、SQLite
  幂等/重启/旧表迁移、上下文投影/cache prefix 不变、父子实例与真实 InProcessDelegation memory
  传播。
- 扩充 `test_runtime_v3_memory.py`（5 个用例）：实例私有到 session promotion、SQLite 重启、
  Kernel recall/finalize、竞赛默认无跨 Run、succeeded terminal replay 幂等 finalize。
- 回归 `test_runtime_v3_agent_instances.py`、配置/Registry/Surface 验证 child scope 继承与
  `read_write/max_records=8` 默认配置，旧 disabled/false 期望按 H4.2/D-05 合同更新并记录理由。
- Runtime V3 全量：`782 passed, 2 skipped`。
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture / migration
  contracts：`58 passed`。
- Ruff、compileall、`git diff --check` 通过；本轮未以 live run 作为集成调试器。

### R286 H5.1 Competition Headless、官方反馈闭环与可恢复结果 Bundle 收口（2026-12-19）

H5.1 的根因不是再写一套竞赛 solver，而是旧 headless 路径还没有真正成为 Runtime V3
Preset/Role/AgentInstance 组合：竞赛 manifest 不能声明起始 Preset/Role，hydrated task 仍会隐式落到
`general/lab`；evaluator-pending 被 ChallengeSession 压成终态 `partial`，重启后无法续跑；wall deadline
只保存在内存/单次调用中、重启会重置；恢复 Running 会话时子进程没有传 `--resume`；headless 未接入
H4.2 的 session-local MemoryPort；竞赛退出仅携带若干路径，没有可审计的官方 verdict、attempt trace、
AgentInstance provenance 与指标 bundle。本轮只补这些合同缺口，不向 Kernel 增加竞赛分支。

实现内容：

- 声明式执行绑定：`CompetitionTaskSpec` 增加可选 `execution`（默认 `main/main_agent`）与
  `limits` 覆盖，并由 versioned Harness Registry 在创建 session/stage 之前校验
  Preset×Role×task_type×`target_context=competition`×`continuity_mode=single_run`；竞赛 hydrate
  写入 competition/challenge/work_session metadata，不再回落到 lab/general。正则提取在配置边界
  校验 pattern 语法并拒绝非 regex 模式携带 pattern；resume 从持久化 hydrated challenge 读取冻结的
  execution/extraction/target 与 workspace seed，终态已有 bundle 时直接幂等读取，后续修改原 manifest
  不会改写已有 Run 的 provenance 或答案提取口径；
- 统一 Harness 执行：`HeadlessRunner` 通过 `ExecutionSelection` 应用 Registry 解析结果，竞赛根
  Agent 可为 `main_agent` 并沿正常 `InProcessDelegationPort` 调度专业 Role；session-local SQLite
  `MemoryPort` 同时注入根 Kernel 与委派端口，竞赛跨 Run 记忆仍默认关闭；官方
  `submit_solution`/Evaluator 继续由原 OutcomeContract、TerminationEvaluator 与 Kernel 执行，
  rejected/pending/unknown 反馈进入下一轮 ModelVisibleContext，模型 FINISH 不能覆盖 rejected；
- 可恢复会话：`SessionStatus.paused` 成为非终态；暂停/evaluator-pending 保留数据库、
  artifacts、workspace 与 hydrated challenge staging；resume 走同一 AgentKernel 事件/checkpoint
  恢复并传 `resume=true`，已有工作区文件不被再次 seed 覆盖；`session.json` 持久化绝对 UTC
  `wall_deadline_at`，恢复只获得剩余时间，过期会话在启动新模型调用前以 failed/exit 20 收口，
  不再保留旧 paused/partial exit code；恢复 Running 子进程显式传 `--resume`，无 DB 的 queued/
  running manifest 才允许从干净首次执行开始；
- 竞赛结果 bundle：新增 typed `netsec.runtime_v3_competition_bundle/1`，原子写入会话根
  `competition_bundle.json`，投影 challenge/session/run、官方 verdict 与有序 evaluator attempts、
  冻结 Preset/Role/TargetContext/ContinuityMode/profile hash、根/子 AgentInstance、Run 指标、
  结果/报告/DB/workspace/artifact 路径；不复制 secret、provider headers、原始 TaskSpec metadata、
  full transcript、raw tool output 或 raw submission body。staging 仅在该终态 bundle 成功写出后清理，
  paused/interrupted 保留；
- 工程边界：`headless.py` 537 行、`headless_providers.py` 349 行、
  `challenge_process_runner.py` 135 行、`challenge_session.py` 610 行、`competition.py` 443 行、
  `competition_results.py` 159 行、`competition_bundle.py` 410 行；新增机械规模门禁，避免再向
  单文件堆回 provider、进程、session、结果提取与 bundle 逻辑。

定向验证：

- 新增 `test_runtime_v3_competition_h51.py`（6 个用例）：多 Role 竞赛 golden trace（main 调度
  cryptography/reverse，rejected 反馈驱动第二次 accepted 提交）；pending 会话跨 manager 重建后
  恢复且不覆盖 workspace；持久 wall deadline 跨恢复不重置；rejected 后模型 FINISH 不能伪造成功；
  CTF Preset/Role、limit override、非法 Role/Preset/regex 边界；CLI 模块机械规模门禁；
- 扩展 `test_runtime_v3_competition_harness.py` 的 CLI 端到端用例，覆盖 `competition --resume
  --session-id` 对终态 session 的幂等 bundle 回收；既有 headless/challenge-session 硬超时 kill、
  取消、隔离、保留和恢复用例全部保持通过；
- H5.1 + headless + ChallengeSession + Competition 最终增量定向回归 `28 passed`（此前包含
  plan/architecture 的组合定向回归 `80 passed`）；拆分/冻结 provenance 的最终改动均包含在
  `28 passed` 中；
- Runtime V3 全量（最终 CLI 子模块拆分前的 H5.1 主干）：`788 passed, 2 skipped`（排除会受整套
  测试 CPU 争用影响的 RSA 16K 位单次模幂时序断言；该断言独立执行 `1 passed in 5.47s`，且本轮
  未修改该能力代码）；最终子模块拆分影响面由上述 `28 passed` 与 docs/architecture `58 passed` 覆盖；
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture / migration
  contracts：`58 passed`；Ruff、compileall、`git diff --check` 通过；未使用 live run 做集成调试。

### R287 H5.2 Live Context Policy、RoE 审批/变更清理与 Sustained 组合收口（2026-12-19）

H5.2 的根因不是再给 `target_context=live` 加一个模型提示，而是旧 V3 只把 `live` 存成
AgentProfile 标签：Runtime/ToolRuntime 没有 typed RoE 合同；环境级 `approval_policy=auto` 可能越过
项目风险模式自动批准写操作；raw shell/process 仅依赖 argv basename 分类；Project `root_domains`
未展开 apex+subdomain，且 V3 `ScopeEnvelope` 会拒绝正常 HTTPS；Sustained Operation 虽已有审批等待、
清理阻断和接管，却没有把 live 授权、审批来源、cleanup 与恢复绑定到同一冻结策略。

实现内容：

- 合同：新增 `LiveContextPolicy`、`LiveMutationMode`、`LiveRawExecutionMode`、
  `ModelVisibleLiveContext`（`netsec.runtime_v3_live_policy/1`）；字段覆盖 policy status、
  allow scope、bounded regex deny、allowed HTTP methods、destructive ceiling、authenticated、
  mutation/raw 模式、UTC 时间窗、approval TTL 与 notes；`TaskSpec`/`TaskAdapterSpec` 可冻结
  policy。新 `contracts/base.py` 统一 V3Model，避免 models 与新合同循环依赖；
- ToolRuntime 执行：`evaluate_live_context` 在 scope 授权之后、baseline/审批/执行之前按固定顺序检查
  status→time window→scope→regex deny→declared method→destructive score→auth→raw/mutation；
  未声明 policy 的 live task 使用只读/raw blocked/GET-HEAD-OPTIONS/无 auth/score=1 的保守默认；
  `raw_execution` 能力不再信任 argv basename 分类，只按显式 raw mode 决定 blocked / operator /
  platform authorized；
- 审批与变更清理：`approval_required` 通过新 `operator_required` 强制等待 operator，即使环境自动
  审批为真；`authorized` 由平台记录 `platform_policy`，审批 scope hash 绑定 live policy digest；
  Kernel 手工审批事件补齐 `source`；live MUTATING 能力缺 cleanup support 时提前拒绝，允许的写操作
  仍强制 baseline→compensating rollback→同路径 readback，pending mutation 阻断终态与 Sustained
  续 Run；
- scope/deny 修正：`ScopeEnvelope` 支持裸 host exact scope 跨 scheme/port，但不隐式扩到子域；
  产品适配器把 Project root domain 明确展开为 apex+`*.domain`，且 full URL/CIDR/IP 保持精确。
  policy allow/deny scope 对 network、resource 与 workspace 目标都构成与 Run scope 的交集；任何显式
  未知 HTTP method 或空 method（按能力默认 GET）都不能绕过 method allowlist。RoE `denied_patterns`
  保持 bounded regex 语义并在 LiveContextPolicy 构造时校验；
- 冻结/继承/恢复：RunManager 在创建 TaskSpec 前解析并冻结 policy，子 AgentInstance 精确继承，
  resume 将请求 policy 与已存 policy 比对并产生 `RunIdentityConflict`；Sustained Operation 的
  `run_template` 持久化 policy，后续 Run、审批恢复与重启接管都继续使用原策略；
- 审计与 context：ToolRuntime 观察和审批 payload 记录 live policy audit 结果；Context 在稳定前缀
  投影无 policy_id/engagement_id 的 `ModelVisibleLiveContext`，notes 脱敏，普通轮次与 resume 前缀
  稳定，policy 改变会改变 Prefix identity 并要求新 Run；
- 产品入口：新增 `runtime_v3_live_policy.py`，从 active RoE 与 `risk_mode` 确定性映射
  safe→read_only/raw blocked、manual→operator approval、open→platform authorized；缺失 active RoE
  时仍按项目 scope/risk mode 生成保守 mutation 姿态，但 raw execution 始终 blocked，并把 policy
  注入通过 engagement 启动的 `RuntimeV3RunRequest`；app wiring 传入 active RoE store；
- 工程边界：`runtime_v3/live_context.py` 462 行、`live_context_contracts.py` 134 行、
  `runtime_v3_live_policy.py` 127 行、`runtime_v3_engagement_scope.py` 35 行，均设置机械上限；
  H5.2 测试拆为 runtime-policy/sustained 两组与共享 fixture 模块，避免单文件膨胀。

定向验证：

- 新增 `test_runtime_v3_live_context_h52.py`（6 个用例）：保守默认阻断 mutation/raw/auth/窗口、
  环境 auto 不得覆盖 manual、未知/空 method 不得绕过 allowlist、resource policy scope 收窄与
  destructive score/auth 错误原因及合同校验、raw 三模式、
  authorized 写操作完整 baseline/rollback/readback、Context 稳定前缀与父子 policy 继承；
- 新增 `test_runtime_v3_live_sustained_h52.py`（3 个用例）：active RoE/risk mode 映射与 root domain
  展开；真实 RunManager+SustainedOperationCoordinator 双审批、清理验证、重新打开 SQLite 与重建
  Manager 的恢复、续 Run policy 继承及改 policy resume 拒绝；模块规模门禁；
- 扩容 `test_runtime_v3_scope_policy.py` 覆盖裸 host scope 不扩大子域；受影响范围
  H5.2 + scope/API/execution/kernel/tool-runtime/approval/sustained/context/compaction/
  agent-instance/memory/contracts/architecture 回归：`250 passed, 1 skipped`；
- Runtime V3 全量（排除既有 RSA 时序断言后）：`797 passed, 2 skipped`；全量执行中
  `test_running_session_manifest_is_recovered_after_restart` 在 CPU 争用下超过原 20 秒等待，单独
  复验该恢复测试与 RSA 测试均通过（`2 passed in 7.72s`）；本轮未以 live run 作为集成调试器；
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan & architecture / migration
  contracts：`58 passed`；Ruff、compileall、`git diff --check` 通过；未以 live run 作为集成调试器。

### R293 R3 统一产品工作台、WorkSession 配置权威与核心操作页收口（2026-12-19）

R3 的目标不是把旧页面换皮，而是结束 V2 Mission/Scope/Cockpit/Task Center 与 Runtime V3 双轨：
项目、WorkSession、Run 和产品读模型成为唯一业务事实，四个核心入口分别承载自由 Agent、已有项目下的
专业任务、项目治理与项目任务追踪。实现没有新增领域 workflow、命令 DSL 或模型命令解析。

实现内容：

- **项目生命周期与不可变配置**：`ProjectUpdateRequest` 支持标题、风险模式、配额、RoE、目标与新增目标
  一次 PATCH；`InMemoryControlPlaneStore` 与 `SqlControlPlaneStore` 同步实现
  `update_engagement_authorization(add_roots)`，生成一个 `ScopePolicySnapshot` 事件并由产品 store
  追加一个新的 `ProjectConfigSnapshot`；重复提交保持幂等。新增 SQL/内存 parity 回归，覆盖完整字段、
  单快照、event payload 与 no-op；
- **WorkSession 配置权威**：专业模式创建/编辑 WorkSession 生成不可变版本，编辑只影响后续 Run，历史 Run
  保留自身冻结 contract/config；启动 Run 时重新读取当前项目 resource policy，项目策略收紧后旧会话不能
  越权启动。删除前端另行拼装专业任务 run 配置的路径；
- **目录、交付契约与结果投影**：Runtime V3 catalog 增加 Presets、TargetContext、ContinuityMode、
  DeliveryMode 与默认值；校验 adapter 真实注册、evaluator 必需与 evaluator-backed adapter 一致性；
  Evaluator feedback 投影原始 artifact id/download；AgentTree 增加 objective/task type/context/
  continuity/max steps/reasoning/result/evidence count；
- **产品 API 与数据边界**：Project 视图和 WorkSession 列表/详情投影真实最近 Run 状态/时间；project
  task 列表支持来源、状态、任务类型、持续模式、交付模式和 offset/limit 后端筛选分页；资源策略读写
  与资源 options 均由已安装 catalog 派生；不修改 Kernel、Judge、Settlement 权威；
- **统一前端工作台**：导航分组为“执行入口 / 项目 / 平台资源 / 系统”，路由迁至 `/agent`、
  `/professional`、`/projects`、`/project-tasks`，旧 `/scope`、`/tasks`、`/runtime`、`/task-center`、
  `/host` 重定向；旧 Cockpit/Scope/Task Center/Composer 页面与组件物理删除，保留单轨；
- **四个核心入口**：Agent Chat 用 unbound WorkSession 收集首轮目标并显示授权确认卡，确认前不创建 Run，
  确认后绑定项目并启动 main Run；Professional Mode 只能在已有项目启动，表单由 catalog 驱动；
  Project Management 负责项目授权、扩域、资源策略和配置快照；Project Tasks 复用 canonical
  `RuntimeV3RunPanel`、AgentTree、ContextInspector、DecisionPanel 与 EvaluatorTrace。

独立审计与浏览器验收中发现并修复的真实缺陷：

1. `ProfessionalTaskForm` 折叠区未渲染字段不进 AntD `onFinish`，编辑会丢失 environment/packs/
   max_steps；已改为 `forceRender` + `getFieldsValue(true)`；
2. 项目编辑曾把 `auto_approve_candidates` 丢回后端默认值；前端类型、项目表单、Switch/说明与
   `ProjectFormDrawer` 的完整字段读取已补齐，实测编辑改名后 `safe_mode`、自定义 RoE/目标/配额和
   `auto_approve_candidates=false` 全部保持；
3. R3 工作区仍被共享壳触发旧 `/engagements?lightweight=true`，浏览器出现旧接口超时；新增
   `isRuntimeV3ProductWorkspace`，R3 页面只刷新自身需要的 health/modelProvider，不再启用或刷新旧
   engagement/mission/conversation 目录，结论以浏览器 console 0 error 为准；
4. 无 token 数据时曾显示 `0%` cache/`$0` cost；Run panel/Context inspector 读取
   `harness_metrics.cache.measured_samples`，无遥测显示“未提供/未采集”；
5. Project Tasks provenance、Context inspector 与移动端 Header 曾挤压/截断；改为窄屏双列/可换行、
   bounded pack overview 与移动端状态点 + `aria-label`；
6. 旧 Composer/Cockpit/Professional CSS 与遗留 selector 已清理；新增机械行数上限覆盖 R3 页面和
   Project drawers；
7. release closure ledger 中旧测试名引用已由 R3 等价新测试更新，未放宽任何验收业务规则。

验证：

- 定向 R3/产品/架构/SQLite 回归：`113 passed`（product API、project read model、agent instances、
  viewmodel、frontend contract、architecture contract、SQL store）；
- 旧路径/构建/守卫回归：`28 passed`；Ruff、compileall、`git diff --check` 通过；
- 浏览器（isolated local API、Edge/Playwright）：四条 R3 路由在 1440x900 与 390x844、zh-CN/en-US
  下 `scrollWidth === innerWidth`、无裸 locale key、console 0 error；旧路由重定向、项目编辑配置保持、
  Agent Chat 授权前无 Run、Professional 任务版本化/任务包上传、Project Tasks 筛选/详情/AgentTree
  均通过；证据保存在 `output/playwright/r3/`；
- 实现提交 `fdab6d765f53301608589a51b1a729b9ac339a5d`；
- clean gate 提交 `356f04948a48bf62cc14011d35fee8c8ce9fc207`：`runtime_v3_r1_gate.py`
  `328 passed / 0 failed / 0 skipped`、19/19 golden/fault；`release_regression_gate.py` unit
  `4105 passed`、failures=0，guard、deterministic replay、frontend typecheck/build 全通过；
- 未启动 live run、未访问真实外部目标或官方 evaluator；R3 关闭，下一阶段进入 R4 结果页面与能力域扩展。

### R292 R2 重审返工与真正收口（2026-12-19）

R291 将 R2 标记为关闭后，按“实现是否真的形成成熟 Runtime 边界”重新审计，确认 R291 的关闭判断
过早，存在会延续到 R3/R4 的实质缺口：

1. **D2.3 资源策略不是 Runtime 硬边界**：production bundle 仍把环境全量 packs、全局 MCP 与 Skill
   handler 接给 ToolRuntime；`capability.search` 可在 Run 内搜索策略外 pack；显式空策略会回退默认
   packs；环境 `allowed_packs` 与项目策略未统一求交集；子 Agent 未继承策略 provenance；持久化 Run
   恢复未校验策略是否被请求扩大；
2. **D2.1 项目生命周期不完整**：缺少产品原生项目创建/重命名/完整 scope 编辑 API；scope 扩展输入
   未统一复用 canonical root 校验，非法 URL port、截断 IP、非规范 CIDR 存在绕过规范化风险；
3. **D2.5 能力结果 provenance 不完整**：`NormalizedCapabilityResult` 没有真实 provider/version、
   action id、duration、environment、redacted target、redaction state；Crypto 缺 RSA/数论结构化
   结论；flag candidate 的原文和 pattern 仍可能进入项目读模型；
4. **D2.2 会话与索引未闭合**：WorkSessionVersion 没有冻结 `config_snapshot_id`；未绑定 Agent Chat
   首次绑定项目不产生新版本；legacy 创建会话不写配置快照；run-link 索引只存在于单测，启动/恢复
   路径不重建；缺少全局 WorkSession 列表；`continuity_mode=sustained` 只写画像而未创建 Sustained
   Operation；
5. **D2.6 持久化/迁移债务**：产品 SQLite 没有 schema version、首次迁移与未知未来版本 fail-closed；
   多进程初始化没有串行锁；旧表缺 additive 列时没有可执行修复；
6. 修复初次落到聚合文件后触发既有机械架构门，说明不能靠把新职责继续塞回聚合模块；本次通过拆分新
   owner 模块解决，未放宽 guard。

本轮实际修复：

- **资源策略进入 Runtime**：`runtime_v3_run_resource_resolution.py` 统一计算 project ∩ environment ∩
  global；`RuntimeV3RunManager` 在 `_task_for` 校验越权 pack/env、显式空集合不回退、恢复时拒绝策略
  变更；`CapabilityPackRegistry.allowed_pack_ids` 约束动态 search/activate，策略阻止返回明确 gap；
  `_production_bundle` 过滤 MCP 与 Skill；Skill adapter 对禁用状态返回 `skill_policy_disabled`；
  `RuntimeV3AgentInstanceResolver` 继承冻结的项目策略/环境/配置 provenance；Runtime 成功结果写入
  provider/version 与 duration，且这些平台执行元数据不再污染 content-addressed artifact 正文；
- **项目生命周期与 scope**：新增 `POST /runtime-v3/projects`、
  `PATCH /runtime-v3/projects/{project_id}`，统一 `classify_scope_roots` / `normalize_scope_roots`，
  创建/扩域目标先做 canonical 校验；重命名和重复 scope 扩展幂等，所有变更追加 ScopeSnapshot 与
  ProjectConfigSnapshot，旧版本不可变；
- **WorkSession、索引与恢复**：创建/编辑/首次项目绑定都冻结 `config_snapshot_id` 并追加版本；
  legacy Agent Chat 创建同样记录配置快照；新增全局 `GET /runtime-v3/work-sessions` 并按 owner
  过滤；应用启动调用 `sync_run_links`，R3 运行期维护 callback 自动修复漂移；Sustained WorkSession
  Run 调用真实 `start_sustained`，返回 `operation_id`，并在创建 Operation 前 preflight；项目任务
  摘要投影 `operation_id`；
- **能力结果与安全边界**：结果新增 provider/version/action/duration/environment/target/
  redaction_state；read model 从 tool.started/completed/failed 事件推导 action id 与 duration，
  从冻结 TaskSpec 取 environment；RSA/数论拆到 `runtime_v3_capability_results_crypto.py`，输出结构化
  valid candidate、semiprime、factorization method/completed/count、modulus bits、exponent checks、
  number-theory operation/counts/bits/hash，不投影 RSA 因子/phi/私钥或原始大整数结果；flag candidate
  只投影 value/pattern hash、length 与 offset；
- **持久化与并发**：`runtime_v3_product_schema.py` 提供 schema version、首次 additive migration、
  旧表缺列修复、未知未来版本 fail-closed 与 `BEGIN IMMEDIATE` 初始化串行化；`ArtifactStore` 修复
  Windows 并发 content-addressed `os.replace` 竞态；
- **工程拆分**：新增 product base/schema、resource inventory/resolver、capability result models、
  crypto normalizer、project capability projection、project operations、product scope、
  product read routes 等职责模块；`product_models`、`product_store`、`resource_policy`、
  `capability_results`、`project_read_model`、`product_service`、`route_runtime_v3_product` 均重新低于
  既有机械上限；`runtime_v3_fast_gate.py` 同步纳入新增模块与 `test_runtime_v3_policy_enforcement.py`，
  未改动任何既有 acceptance guard。

验证（clean commit `f108d69ab022d5e83e03132ee91ab74b5caf5bbf`，`dirty=false`）：

- `scripts/runtime_v3_fast_gate.py`（变更集）：Ruff 全通过，受影响 Runtime V3 回归
  `619 passed / 1 skipped`（Windows symlink 条件 skip）；
- `scripts/runtime_v3_r1_gate.py`：`passed=true`、`dirty=false`、`327 passed / 0 failed / 0 skipped`，
  19/19 golden/fault 节点通过；
- `scripts/release_regression_gate.py`：`passed=true`、`dirty=false`，unit `4097 passed / 6 skipped`
  （均为既有平台条件 skip）、guard `187 passed`、deterministic replay `87/87`、frontend
  typecheck/build/bundle budget 全通过，failures=0；
- 新增/扩展回归覆盖：项目创建/重命名/scope 规范校验、WorkSession 绑定版本与配置快照、启动重建
  run-link、schema migration 与未来版本 fail-closed、显式空策略、environment 交集、production
  MCP/Skill/search 过滤、子 Agent 策略继承、持久化 Run 策略扩大拒绝、Sustained Operation 真启动与
  preflight、能力结果 provenance、RSA/数论结构与秘密不泄漏、artifact 并发写入；
- 未启动 live run；R2 D2.1–D2.6 在 R292 后真正关闭，下一阶段 R3 尚未开始。

### R291 R2 产品数据基础、资源策略、能力结果归一化与项目读模型（2026-12-19）

> 本条目记录的是首次实现快照；其“R2 关闭”结论过早，已由 R292 纠正。保留历史记录以追踪回归来源。

R2 的根因不是缺少几组页面字段，而是 V3 已有 Run/Evidence 真相，却没有稳定的 Project、WorkSession、
资源策略和可重建项目读模型。若直接让页面从事件或 Mission 拼数据，会再次形成第二套真相；若把项目配置
写回 mutable ScopeSnapshot，又会破坏历史 Run 的冻结授权。本轮先把产品数据底座建立起来，再进行 R3
前端改造。

实现内容：

- **D2.1 项目身份与不可变配置**：`project_id == engagement_id`，不新建重复 Project 表；新增
  `runtime_v3_project_snapshots` 保存 `ProjectConfigSnapshot`（ScopeSnapshot、ProjectResourcePolicy、
  policy/config hash、version、previous id、actor/reason）。首次访问惰性生成 v1，旧 Engagement 历史
  事件不迁移删除；scope 扩增、项目重命名均生成新的 `ScopePolicySnapshot.snapshot_id` 与配置版本，
  旧配置快照仍可读取。资产授权改为按当前 ScopeEnvelope 重验实际资产值，不再以旧 snapshot id 标签
  放行越界资产。
- **D2.2 WorkSession 与 AgentInstance 树**：新增 `runtime_v3_work_sessions`、
  `runtime_v3_work_session_versions` 与可重建 `runtime_v3_work_session_runs` 索引；区分
  `agent_chat` 与 `professional_task`，professional 必须绑定已有项目、objective 和 delivery
  contract，编辑追加版本，不覆盖历史。Run 的 project/work-session/version/config provenance 冻结在
  TaskSpec.metadata；旧 `/engagements/{id}/runs` 路径自动复用或创建 Agent Chat WorkSession，
  AgentInstance 树从 `agent_instance.*` 事件与 root binding 投影，不存第二棵树表。
- **D2.3 ProjectResourcePolicy**：五类资源统一为 `ResourceSelection`（allowlist/all_installed/none）；
  默认策略冻结项目创建时的核心 capability packs 与已安装环境 profile，Skills/MCP/Knowledge 默认关闭，
  由显式 operator 请求启用；global installed 是硬上限，project 只可收窄，Run 显式请求越权 fail-closed。
  Run 最终 pack/environment、config snapshot id 与 policy hash 冻结保存，后续项目修改只影响未来 Run。
- **D2.4 项目读模型**：按需从 Runtime V3 TaskSpec/events 重建 `ProjectReadModel`，不设执行/判定缓存表；
  资产来自结构化 capability result，按 `(asset_type, canonical_value)` 跨 Run 去重并保留
  run/observation/evidence/capability provenance；Coverage 区分 observed/observed_negative/unknown/
  blocked/unavailable，缺失观测不显示为“无风险”；Finding 只聚合 Judge 已接受且证据绑定的 Finding，
  不重新评级；Run Report 与项目 Dossier 保留 source revision/hash 和来源 Run；Dossier 显式列出
  missing report 与 pending delivery。
- **D2.5 能力结果 Normalizer**：新增分域模块，覆盖 Recon（DNS/reverse/CIDR/TLS/TCP/nmap）、
  OSINT（entities/source/correlation）、Web/API（HTTP/Browser/session/OpenAPI/GraphQL/AsyncAPI/gRPC/
  contract diff）、Host/AD/Cloud（AD identity/LDIF/Linux baseline/IAM/K8s/Terraform）、Crypto/Binary/
  Pwn/Forensics/Repair 以及 CTF/Benchmark（flag candidates、evaluator feedback）；HTTP body/header、
  binary strings、原始敏感值不进入项目投影，未验证 flag 保持 `unverified` 且不暴露为 accepted answer；
  未知 result kind 标记 unclassified，不从自由文本/任意 target 猜资产。
- **D2.6 API、权限与无第二真相**：新增 Runtime V3 产品路由：项目列表/详情/config 历史、scope 扩展、
  resource-policy 读写、项目/全局 WorkSession、WorkSession run 启动、项目任务列表/read-model/
  assets/coverage/findings/reports/dossier/capability-results 与 run agent-tree；写接口 actor 由认证
  上下文强制覆盖，跨租户项目/会话返回 404；所有响应带显式 schema_version。产品 store 的 run 索引
  不保存 status/terminal/evidence/report/verdict，机械审计确认事件流仍是唯一执行真相。
- **工程拆分**：产品数据类型、project-config store、work-session store、资源策略、capability result
  normalizer 五域模块、project runtime/delivery/read-model 与 product service/route 分离；新增模块
  行数上限门（最大 600 行），无单文件聚合膨胀。

验证（clean commit `7b685ab597f98e9226ac2aec18da8490e955a9c9`）：

- `scripts/runtime_v3_r1_gate.py`：`passed=true`、`dirty=false`、`324 passed / 0 failed / 0 skipped`，
  19/19 golden/fault 节点 passed；
- `scripts/release_regression_gate.py`：`passed=true`、`dirty=false`，unit `4073 passed`、
  guard `187 passed`、deterministic replay `87/87`、frontend typecheck/build 通过，failures=0；
- R2 专项测试覆盖配置版本只追加、WorkSession 版本/重开恢复/权限、资源策略默认与越权拒绝、能力结果
  归一化与脱敏、项目读模型确定性重建/空与 legacy 状态、Evaluator 交付和 AgentInstance 树、API
  分页/版本/负例与无第二真相 schema 审计；
- 旧 `test_create_app_smoke` 路由漂移报警因 R2 新增一个 included product router 由 348 明确推进到
  349，并在注释与 R2 API 测试中绑定；未放宽任何业务合同；未启动 live run；
- R2 D2.1–D2.6 全部 `VERIFIED`，R2 关闭；下一阶段 R3 尚未开始。

### R290 R1 Agent 协作连续性、只读并发、委派回执与覆盖率收口（2026-12-19）

R1 关闭前按“成熟 Agent 是否真的能协同工作”而不是“单测是否全绿”复核，发现四项会直接破坏
自主安全 Agent 体验的实现缺口：

1. 子 Agent 仍以自身 `task_id` 作为 HTTP/Browser/Shell/pwn process 会话键，父 Agent 已建立的
   登录态与交互进程无法被专业子 Agent 复用；若同一 TaskSpec 被复用，不同 Run 还会串会话；
2. 内置纯本地只读分析能力只认显式 `concurrency_safe` 标记，实际全部被 ToolRuntime 全局执行锁
   串行化；同时 HTTP cookie jar 是共享隐式会话，不能因为 GET 是只读就误判为可并行；
3. 无独立 Verifier 的子 Kernel 正常 `model_finished` 会以 `partial` 结束，委派边界原样映射，
   导致父 Agent 永远收不到干净的专家完成回执；预算耗尽与正常收束没有在委派合同中区分；
4. Harness 指标在部分模型决策缺少 context sample 时仍可能显示 clean pass；R1 required suite
   出现 skip 时也未 fail-closed。

实现内容：

- 新增 `session_scope.py`（80 行机械上限）：RunManager 冻结每个 Run 唯一的
  `session_scope_id`；子 AgentInstance 继承父 scope；HTTP cookie jar、Browser、Shell/process、
  pwn interactive process 与 `web.session.login` 统一使用该内部 scope。同一 Run 父子共享登录/
  交互状态，不同 Run 隔离；scope ID 不进入模型工具 schema；
- `capabilities.execution_is_concurrency_safe()` 按执行语义分类：显式覆盖优先；只有
  `READ_ONLY`、provider 链全为 `PYTHON_RUNTIME`、非 `raw_execution`、非 `implicit_session`
  才允许绕过全局执行锁。为 `web.http.request`/`api.http.request` 与 pwn 交互进程补齐
  `implicit_session` 语义；同目标 mutation lock、approval、baseline/rollback/readback 不变；
- `InProcessDelegationPort` 将子 Kernel 正常的 `partial/model_finished` 在委派边界映射为
  `completed`；预算耗尽、暂停、清理未决等仍为 `partial`，子证据继续是 candidate，父/根 Run 的
  Judge、Verifier、Evaluator 仍是最终权威；
- `harness_metrics.py` 新增 `context_sample_coverage` gate：模型决策数 > 0 时，missing/
  malformed 非零或 valid sample 数不等于决策数即 `not_measured`，整份报告为 `incomplete`；
- `runtime_v3_r1_gate.py` 要求 required suite 零 skip；R1 manifest 与 fast-gate 补齐
  model_roles、phase2_lifecycle、skill_registry_adapter、agent_collaboration，并增加
  父子会话共享、纯本地只读并发、子委派预算耗尽三类 golden/fault 节点。

验证（clean commit `c079bd10e534924e105d88803afba8f01b242950`）：

- `scripts/runtime_v3_r1_gate.py`：`passed=true`、`dirty=false`、`323 passed / 0 failed / 0 skipped`，
  19/19 golden/fault 节点 passed；
- `scripts/release_regression_gate.py`：`passed=true`、`dirty=false`，unit `4055 passed`、
  guard `187 passed`、deterministic replay `87/87`、frontend typecheck/build 通过，failures=0；
- 全量 `test_runtime_v3*.py` 预检：`817 passed, 2 skipped`（skip 仅为当前 Windows 主机 symlink
  或可选 Playwright 环境不可用，不在 R1 required suite）；Ruff、compileall、`git diff --check` 通过；
- 未修改任何 guard/acceptance 期望以迎合实现，未启动 live run；R1 阶段正式关闭，R2 尚未开始。

### R289 H6.2 R1 Golden Trace/Fault Injection 汇总、离线 R1 门与 R1 收口（2026-12-19）

H6.2 发现的门禁缺口不是“测试不存在”，而是 `runtime_v3_fast_gate.py` 的核心变更选择表仍停留在早期
测试集合：H2 concurrency/instances、H3 base/progressive、H4 compaction/memory、H5 competition/live
与 H6 metrics/recovery 等后续阶段测试没有随核心变更自动选中；同时缺少一份把 H1.1–H6.2 与代表性
golden/fault 节点绑定、按 JUnit 实际执行结果判定的 clean-commit 汇总门。若直接宣布 R1 完成，后续对
Kernel 的任何修改都可能跳过关键回归，形成假收口。

实现内容：

- 新增单一清单 `tests/fixtures/runtime-v3/r1-gate.json`（`netsec.runtime_v3_r1_gate_manifest/1`，
  `mode=offline_only`），将 H1.1–H6.2 映射到 required tests；crosscutting 覆盖 fake-provider vertical
  slice、contracts/event/evidence/recovery/architecture/plan/requirement ledger；并登记 16 个必须真实
  执行的 golden/fault 节点（并发锁、pending tool/delegation 不重放、sustained crash reuse、provider
  native cache 回放、memory 隔离、competition feedback/restart、live approval/cleanup/continue、H6
  cache/context 与 recovery replay detector）；
- 新增 `scripts/runtime_v3_r1_gate.py`（`netsec.runtime_v3_r1_gate/1`）：展开清单、一次运行 required
  tests、解析 JUnit XML，要求存在真实 passed 且任何 failed/error 失败；逐 golden/fault 节点要求
  passed，missing/failed/skipped 均失败；start/end commit 不一致、worktree dirty、manifest/运行集合
  不一致均 fail-closed；
- 修正 `scripts/runtime_v3_fast_gate.py` 的核心选择表，补齐 19 个 H2–H6 测试文件及 R1 gate 自身；
  增加脚本/清单规则。`test_runtime_v3_r1_gate.py` 机械核对 phase 完整性、测试文件存在、golden/fault
  函数存在、fast-gate 选择覆盖与 evaluator 的 dirty/missing fail-closed；`test_runtime_v3_fast_gate.py`
  增加完整 R1 suite 选择与 R1 脚本规则回归；
- 文档：新增 `h-m6-r1-golden-fault-gate.md`，更新设计索引、路线图、能力矩阵与
  `11-test-strategy-and-ci-efficiency.md`；H6.2 改 `VERIFIED`，R1 退出条件关闭，R2 作为下一阶段但
  尚未开始；未修改运行时行为、guard 期望或任何 live 配置。

clean-commit 验收（实现 commit `dbcf612c9b94451bacf5911a452bdb2f88c7f69f`）：

- `python scripts/runtime_v3_r1_gate.py`：`passed=true`、`commit=dbcf612c9...`、`dirty=false`；
  `300 passed / 0 failed / 0 skipped`，16/16 golden/fault 节点均为 passed，failures 为空；
- T3 全量门 `python scripts/release_regression_gate.py`
  （即 `runtime_v3_fast_gate.py --full` 的最终通道）：`passed=true`、同一 clean commit、
  `dirty=false`；unit `4048 passed`、guard `187 passed`、deterministic replay `87/87 passed`、
  frontend typecheck 与 build 均退出 0，failures 为空；
- 未决失败：0；未启动 live run；未以 live run 作为调试或验收；未放宽任何 guard/baseline 期望。
- R1（H1.1–H6.2）在本次离线证据下正式收口；后续从 R2 产品数据基础与能力结果投影继续。

### R288 H6.1 Harness 指标、阈值门与单一事件投影收口（2026-12-19）

R1 的 H6.1 根因是 Harness 指标仍散落在 ViewModel 的事件循环中：model/token/cache 有一套局部累计，
context/active tools/memory/delegation/recovery 没有事实投影；provider 未返回 cache 字段时与
“真实 0% 命中”不可区分；也没有可机检的稳态 cache、稳定前缀、memory scope、delegation type 与
recovery replay 门。继续在 UI 或模型 prompt 补字段会形成第二套口径，无法支撑跨方向复用。

实现内容：

- 合同：新增 `HarnessMetricsReport` 与 `netsec.runtime_v3_harness_metrics/1`，覆盖 model usage、
  cache、context、active tools、delegation quality、memory isolation、recovery 与 typed gates；
  `HarnessContextSample` 定义 `netsec.runtime_v3_harness_context/1`；`RunViewModel.harness_metrics`
  为 additive 投影，既有 `RunSummary` token/cache/cost 字段仍保留；
- 单一事实源：`RuntimeV3ViewModelProjector` 在同一 `projection_snapshot` 上调用纯函数
  `project_harness_metrics(events, task)`；移除 ViewModel 内重复 usage 累计，RunSummary 的
  model_calls/prompt/cached/uncached/cost、provider/model identity 改由该投影填充；
- 真实上下文采样：AgentKernel 在每轮 `ModelVisibleContext` 构造后生成只含计数/代际/hash 的
  `HarnessContextSample`，写入 `model.decision.context_sample`，包含 stable prefix hash、history/
  observation/evidence 指针、active/resident tool、tool-surface hash、control actions、compaction
  generation、四层 memory recall 计数与 scope 越界数；不包含目标/memory 正文、内部句柄，不进入
  `ModelVisibleContext`；
- cache 真实性：`metered_usage()` 记录 `cache_telemetry_reported`；只有 provider 真实返回 cache
  hit/miss 字段才成为 measured sample，缺失显示为 `None` + `not_measured` 并累计
  `missing_telemetry_samples`，不伪造 0%。冷启动按 AgentInstance 排除，后续 provider 调用聚合
  steady-state cache；旧 RunSummary 口径保持兼容；
- typed gates：稳态 cache ≥90%、stable prefix 变化=0、memory scope violation=0、委派结果合同错误=0、
  恢复 pending action 重放=0；报告 status 由 gates 推导，任何 failed → `failed`，无 failed 但有
  `not_measured` → `incomplete`，否则 `passed`。缺测与失败语义明确分离；
- delegation/memory/recovery 事实：delegation 从 `model.decision`/`action.rejected`/
  `delegation_*` observation 统计 completed/partial/blocked/unavailable/cancelled/failed/unknown、
  completed/evidence-bearing rate、缺口、步骤、token、role 数与深度；memory scope 由 raw recall
  `scope_key` 在投影前校验；recovery producer 写入通用 `recovery_kind`，恢复后的同名 pending
  `tool.started` 会被精确计为重放；
- 工程边界：按职责拆为 `harness_context.py`（113）、`harness_usage_metrics.py`（180）、
  `harness_context_metrics.py`（162）、`harness_execution_metrics.py`（190）、
  `harness_metric_utils.py`（21）、`harness_metrics.py`（218），均设机械行数门；`kernel.py`
  保持在 3,500 行硬上限内，`viewmodel.py` 由 728 行降至 596 行；无任务/目标特判、无命令解析、
  无 workflow 分支。

定向验证：

- 新增 `test_runtime_v3_harness_metrics_h61.py`（4 个用例）：metered usage 明确标记 cache 遥测
  是否存在；真实 AgentKernel 产生 context sample 并聚合冷启动 + 稳态 cache 96% 通过 90% 门；
  cache 缺失为 `not_measured` 而非 0、80% steady 回归失败且旧 RunSummary 字段一致；stable prefix
  漂移、active tool surface 变化与 competition 跨 scope memory 泄漏分别可观测并触发 gate；
- 新增 `test_runtime_v3_harness_recovery_h61.py`（3 个用例）：delegation completed/partial/
  blocked/unknown/malformed 与证据率、缺口/步骤/token 统计；真实 pending mutation 恢复采样且
  不重放，合成同名 `tool.started` 重放 trace 被 gate 拒绝；malformed context sample 被显式计数且
  不破坏 ViewModel；
- 受影响范围 H6.1 + viewmodel/context/compaction/memory/isolation/execution/kernel/fault-recovery/
  recovery/H5.2/judge/agent-surface/contracts/architecture/plan：`240 passed, 1 skipped`；
- `tests/guard`：`187 passed`；docs layout / requirement ledger / plan+architecture / 既有 V3
  metrics gate / acceptance report：`66 passed`；API/frontend contract/scope API/H5.1：`38 passed`；
  Ruff、compileall、`git diff --check` 通过；未使用 live run 调试本阶段实现。

### R234 Reporting DTO 与持久化读取边界拆分（2026-12-13）

`reporting.py` 仍同时承载报告 DTO、旧 snapshot 兼容、事实投影、正文生成和 Markdown
渲染。本轮先拆最稳定的数据契约层，新增 `reporting_models.py`：

- `ReportSection`；
- `EngagementReportResponse`；
- `REPORT_SCHEMA_VERSION`；
- `readable_report_payload` 的 legacy snapshot 字段清理边界。

`reporting.py` 从新模块导入并继续 re-export，现有路由、存储、前端 contract 与测试 import
保持不变。新增架构门禁止三个 DTO/兼容入口重新内联到聚合文件。

规模：`reporting.py` 8,109 -> 8,027；`reporting_models.py` 75 行。定向验证：
report maturity、legacy snapshot、finding text、ledger consistency、bounded projection、
标题平台事实、报告 section 本地化与 architecture contract 共 `88 passed`；
Ruff、compileall、`git diff --check` 通过。
