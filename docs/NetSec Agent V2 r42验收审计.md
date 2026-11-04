# NetSec Agent V2 r42 验收审计与问题分层

日期：2026-11-04

## 1. 样本

- Engagement：`eng_r42_dvwa_20261104`
- Host run：`host_asset_url_8762a07214b45d185617_handoff_d41cc1756e97cb25`
- 模式：`open_mode`
- 远端宿主机：Kali
- 目标：Windows DVWA，经反向 SSH 隧道映射为 Kali 的 `http://127.0.0.1:19100/login.php`
- 终态：`budget_exhausted`

该样本不是验收成功样本。它的价值是首次完整走过 Stage 1、自动交接、Host 目标会话、Judge、结算和报告，并把剩余问题集中暴露出来。

## 2. 原始 A–K 读数

原始评分：`0.6463 FAIL`。

用修正后的 evidence standard / canonical ledger 重生成同一 r42 报告后，评分提升为 `0.7195 FAIL`：confirmed 从 4 变为 6，类别从 4 变为 5，假设闭合与业务结果检查通过。剩余失败只来自该 run 已经发生的预算耗尽、旧输入面和旧上下文消耗，不能通过事后重算抹掉。

| 维度 | 结果 | 主要读数 |
| --- | --- | --- |
| A 授权、Scope 与输入契约 | FAIL | Host 以 budget exhausted 结束，报告只能是 partial |
| B Recon 与阶段交接 | PASS | Stage 1 完成并自动进入 Host |
| C Host 执行完整性 | FAIL | 57 turns / 61 model calls / 122 tool calls，预算内未完成结算 |
| D 假设与模型决策 | FAIL | 原始投影闭合率 0.667 |
| E 工具、技能、知识与 MCP | PASS | Skill、Knowledge 与专业工具均有真实调用；无无效参数 |
| F 证据完整性与归因 | PASS | 证据引用与工件完整性通过 |
| G Judge、账本与结算 | PASS | 结算链可运行 |
| H 覆盖与业务结果 | FAIL | 原始投影 4 confirmed；输入覆盖 0.245 |
| I 报告质量 | WARN | 字段完整性已修复；报告停在 draft |
| J 上下文、缓存与效率 | FAIL | cache 0.643；prompt median 24,959；10 次压缩 |
| K 前端、恢复与可运维性 | PASS | 报告/事件/runtime API 延迟在阈值内 |

## 3. 原始投影中不是能力缺失的部分

r42 的 Host typed state 与独立 judgement ledger 出现了双真相：

- stored XSS claim 在 Host state 中为 accepted，但 ledger 将 `state_change_readback` 判为 insufficient。
- authenticated phpinfo claim 在 Host state 中为 accepted，但 ledger 将 `differential` 判为 insufficient。
- 因而报告只显示 4 confirmed。按证据语义修正后，该样本实际包含 6 条已证明发现、5 个类别：SQLi、命令注入、路径穿越、反射/存储 XSS、信息泄露。

根因不是模型没有发现，而是：

1. Host 即时 Judge 与完成投影使用了不同的 class evidence gate；
2. evidence shape 词表遗漏了合法语义：stored XSS 的状态回读、信息泄露的受控 differential；
3. hypothesis ledger 只对 projection 中的 `accepted` 做二次审核，导致状态和账本不一致。

## 4. 本轮确认的结构问题

### 4.1 输入面污染

读取包含 HTML 的 artifact 时，结果本身没有 HTTP 来源 URL。系统错误地把空或 `#` 的 form action 解析到 Host 根目标 `login.php`，于是上传、XSS guestbook 等字段被登记成 login 输入。

r42 因此产生了 44 个输入单元，其中大量是重复、错误绑定的组合，直接放大了覆盖债务和模型轮次。

修复：只有工具结果带有真实 HTTP 请求 URL 时才按 document 解析表单；纯附件读取仍提取链接，但不凭空绑定到根页。

### 4.2 固定 class × input 矩阵

当前覆盖层对每个输入位置套用固定的 6–7 个漏洞类，并把完整笛卡尔积作为 finish gate。r42 因此要求模型为 login password 等单元判读 command injection、open redirect、SSTI 等无关组合。

这与“自主安全 Agent”目标冲突：系统应要求每个已观察输入被模型审查，但具体漏洞类应由目标语义、证据、Skill/Knowledge 和模型假设决定，不能由平台预置清单强制穷举。

修复方向：结构 floor 只作为探索提示；强制 finish gate 只包含模型明确声明 applicable、尚未 verdict 或 justified narrowing 的 class/unit 对，以及未审查的输入单元。模型仍可提出任意新 class。

### 4.3 双 Judge / 双真相

Host 即时判定与 judgement ledger 各自执行证据标准，导致 accepted 与 needs_evidence 同时存在。

修复方向：新增单一 canonical verdict 边界。带 class 和 evidence shape 的即时 Judge verdict 必须套用 ledger 的同一 standard，再写回 obligation/hypothesis 投影。

### 4.4 Budget exhausted 被投影成 failed

Host run 正确终止为 `budget_exhausted`，runtime task 却显示 `failed`。这会误导操作员把预算决策点当成运行时故障。

修复：task 投影改为 `waiting_user`，保留 `host_target_loop_budget_exhausted` 决策码。

### 4.5 已解决的来源归因 blocker 没有清除

Stage 1 完成 source-attribution retry，并写入了有效 `source_usage`，最终 task 仍携带上一轮的 `source_attribution_missing`。

修复：当前响应一旦包含有效 source usage，清除对应的陈旧 blocker；其他 blocker 保留。

### 4.6 上下文与工具目录过大

r42 每轮常驻 26 个完整工具 schema，约 37K 字符；历史工具批量输出还会推动 transcript 反复从约 20K 增到 50K 再压缩。

离线 cache-prefix replay 给出了更直接的归因：如果把同一事件流按纯追加处理，预测命中率为 `92.3%`；实际只有 `69.2%`。最差的 prefix break 每次浪费 4.2–4.9 万字符，均发生在 transcript 压缩后“中间前缀变化”。因此主要损失不是 provider 不缓存，而是自写 compaction 在固定前缀之后改写了历史块。

修复：

- Host 起始工具面收敛到 15 个稳定协议/核心工具，加最多 2 个 MCP；专业长尾工具通过 `tool_search` / `tool_detail` / `tool_call` 渐进发现；
- 单批工具全文预览总预算进一步收紧到 4K 字符，公平分配，完整内容仍保留在 artifact/evidence；
- 减少无效轮次后，runtime compaction 将更少触发；后续应继续把自写字符阈值替换为 LangChain/LangGraph 的总结/消息裁剪中间件；
- 不降低工具能力，只把完整 schema 和原始输出从每轮上下文移到按需读取。

### 4.7 报告生成接口同步阻塞

前端“生成报告”调用的是同步 `report-writer:run`。该接口会串行生成项目和每个 mission 的结果/审计报告；即使报告已经落盘，浏览器请求仍可能保持数分钟。

修复：Web 改用已有的 `report-writer:enqueue` 异步入口，继续通过 runtime/event 轮询读取进度；同步入口保留给 CLI 和明确需要等待的维护脚本。

## 5. 分层结论：问题到底在哪

| 层 | 结论 | 说明 |
| --- | --- | --- |
| 系统设计 | 核心问题 | 固定 class×input 矩阵、双 Judge、状态/账本双真相 |
| Agent 设计 | 核心问题 | 证明粒度正确，但覆盖与结算把探索变成矩阵补作业 |
| Runtime/工程 | 重要问题 | 重复 runner、租约续约、终态晚写、输入来源绑定、预算终态映射 |
| 上下文/缓存 | 重要问题 | 过大工具目录、批量工具输出和无界 transcript 导致频繁压缩 |
| SDK 使用 | 需要改进 | LangGraph 只被当图执行器；通用消息裁剪、总结、工具限流等成熟能力未充分复用 |
| 模型能力 | 非首要根因 | GLM/DeepSeek 能形成并证明 SQLi、命令注入、LFI、XSS、信息泄露；harness 错误投影和错误输入面才是主要损失 |

## 6. SDK 边界判断

不应把安全领域的对象模型、证据等级、scope、risk gate 和审计语义整体交给通用 Agent SDK；这些必须保持自研且可测试。

应该停止自研的通用能力：

- 消息裁剪、总结与上下文窗口管理；
- provider tool-call 协议与并行工具循环；
- checkpoint、resume、thread 状态持久化；
- 通用工具限流、重试和 backoff；
- subagent 生命周期。

LangGraph/LangChain 已具备这些能力。后续应逐步用其 middleware/trimming/checkpoint primitives 替换当前自写字符阈值逻辑，同时保留 Journey 自身的证据对象和 claim 判定。

## 7. 已补回归

- 重复 runner 不得覆盖健康运行；
- 终态晚写不得二次 terminalize；
- Host model/tool/Judge 长调用持续续租；
- 附件 HTML 不得把表单挂到根页面；
- stored XSS 状态回读、信息泄露 differential 走 canonical evidence gate；
- 即时 Host Judge 与 ledger 使用同一 class gate；
- 固定 floor 不得进入强制 finish gate；
- 预算耗尽是 waiting-user 决策，不是 runtime failure；
- 已解决 source attribution 不得残留 blocker；
- 工具批量 transcript 有总预算。

## 8. 当前验证

- Host/target/coverage/evidence/report/daemon/SDK-window 定向回归：`446 passed`
- 全 guard：`147 passed`
- agent-framework Host 关键路径：通过
- frontend typecheck：通过

## 9. 下一次验收必须满足

1. 无重复 runner、active lease 和晚写风暴。
2. Stage 1 来源归因完成后不残留 blocker。
3. 输入面不出现跨页面错误绑定，覆盖债务只来自真实观察与模型声明。
4. 同一 claim 在 Host state、judgement ledger、report 中状态一致。
5. 预算耗尽显示为操作员决策点，而不是失败。
6. Host 正常完成时 findings ≥ 6、类别 ≥ 5，且每个 confirmed 字段完整。
7. cache hit ≥ 85%、prompt median ≤ 16K、compaction ≤ 2、Host turns ≤ 40、model calls ≤ 45；若仍未达到，必须用分段读数解释，而不是只看总分。

## 10. 工作区约束

以下 7 个无关 Skill 删除继续保持未提交：

- 3 个 OWASP WSTG Skill
- 4 个 MITRE ATT&CK Skill

未给当前会话挂 heartbeat automation。
