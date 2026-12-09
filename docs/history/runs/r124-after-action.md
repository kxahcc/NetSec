# R124 运行复盘与收口记录

## 结论

R124 不是通过验收：Host 最终为 `budget_exhausted / settlement_coverage_incomplete`，
scorecard 为 **FAIL，0.7188**。但它提供了比 R123 更强的回归证据：漏洞能力没有崩溃，
结算语义和覆盖债务收敛仍有缺陷。

R124 正面结果：

- 20 个 confirmed finding，9 个类别，0 重复。
- 核心 DVWA recall 6/6，扩展 recall 5/6。
- finding 证据绑定率 100%，surface observation 误分类 0。
- 117 turns，148 model calls，198 tool calls。
- provider cache 89.82%，无 transcript compaction。
- Report Writer 最终完成，运行后无遗留任务或租约。

R124 关键失败：

- Host 在最后结算回合耗尽，报告只能 partial。
- 运行时 canonical debt 16 条，其中大量不是真实未证明漏洞。
- 最后一张 `finish` 又被 claim triage 打回，下一回合已经不可能完成收尾。
- 结果数量虽然提高到 20，但 turns/calls 和 prompt 体积仍不成熟。

## 根因

### 1. 资源级 applicability 没有批量生效

模型已经为 CSP JSONP、JavaScript 和 Captcha 提交了 endpoint/method 级审查记录，
但这些记录使用 `location=resource`。旧 reducer 只按具体 input unit 查找 disposition，
因此同一 endpoint/method 下的 GET/POST 表单字段继续生成机制债。

这不是模型漏判，而是领域账本没有正确消费模型已经给出的批量判断。

### 2. cleanup 已验证，旧 mutation 债没有按具体资源收敛

R124 中存在先失败、后同一上传文件被成功清理的事务序列。旧 reducer 逐行计数，
不会让后续 `restored_to_baseline=true` 的精确清理覆盖历史失败，因此产生两条伪 mutation debt。

不能简单地“后一次事务清空所有旧债”：只有后续事务触碰同一具体资源、存在交集且请求主语不完全相同，
才允许收敛。

### 3. evidence opportunity 没有合法的工具外 triage 表达

结算阶段已经冻结 target tools，但只剩低质量或无法形成 claim 的 evidence opportunity。
模型只能用自然语言在 `finish.reason` 中说明“不构成 finding”，平台不能把 prose 当结构化状态；
同时没有明确要求用 exact endpoint/method 的 `surface_review_records` 消费对应 opportunity。

结果是 finish 被 triage gate 拒绝，随后 model 再提交 claim，最后到预算边界。

### 4. proof revision 抬高了 frontier 数量

同一 endpoint/class 的 broad claim 和 narrower revision 都是未闭合义务时，旧 coverage debt
按 obligation id 各算一条。详细 obligation 与 Judge 历史应保留，但 live coverage frontier
应是一条可执行的 target/class 债务。

### 5. finish 没有感知“这是最后一回合”

turn 116 的 finish 是 truthful partial 的合理候选。旧逻辑要求继续做一次 claim triage，
但 settlement allowance 只剩 turn 117，于是系统选择了注定无法再 finish 的路径。

## 已实施的通用修复

1. `domain_ledger` 现在把模型-authored resource-level applicability 应用到同 endpoint/method 的所有输入运输；
   仍要求 reason 和非空、已存在的 evidence basis，防止 prose-only 清债。
2. 后续 verified cleanup 只有在触碰同一具体资源、时间更晚、endpoint 集合存在交集且不完全相同时，
   才收敛旧 mutation debt。
3. 模型-authored `surface_review_records` 现在可以 triage exact endpoint/method 的 evidence opportunity，
   但必须命中该 opportunity 的原始 evidence refs；普通 `tested/visited` 单页访问不能吞掉漏洞证据。
4. 同一 target/class/effect 的 proof revisions 合并为一个 live coverage frontier；底层 obligation、
   proof attempt 和 Judge verdict 不删除。
5. settlement 在最后一回合不再强制要求下一 turn 才能完成的 triage；该 finish 会进入
   `truthful_partial_finish`，所有真实未闭合 proof debt 明确保留，而不是伪报 `budget_exhausted` 完成。
6. Host system policy 明确 resource-level batch disposition 与 evidence opportunity triage 合同，
   同时保持 policy 长度上限。

## 用 R124 保存状态做的离线回放

不调用模型，不修改远端运行：

- 原始 e49 reducer：16 条 debt。
- 新 reducer：8 条 debt，其中 evidence triage 3、proof 4、mechanism 1。
- mutation debt 从 2 降到 0，mechanism debt 从 5 降到 1。
- 再按新合同模拟模型提交 3 条精确 opportunity disposition 和 1 条 GET xss resource review：
  只剩 4 条 genuine proof debt，结构伪债为 0。

剩余 4 条 proof debt 是真实未证明命题，应作为 truthful partial 保留，不能为了“覆盖率好看”自动消除。

## 验证

- `test_canonical_domain_ledger.py` + `test_host_target_agent_loop.py`：419 passed。
- 四个 ledger/context/loop 文件：500 passed。
- contract/coverage/proof/worker/scorecard/oracle 相关套件：170 passed。
- Ruff `E4,E7,E9,F`：通过。
- `compileall`：通过。

## 尚未宣称解决的成熟度问题

本轮修复关闭的是 R124 暴露的结构性结算错误，不代表系统已经达到 9/10 成熟度。
仍需后续验收证明：

- 正常 `finished`，而不是依赖最后一回合 partial fallback。
- R123 的 17 findings 下限不回退，目标继续接近 21。
- turns 和 model calls 明显下降。
- skill/knowledge/MCP 只在与证据缺口相关时进入决策闭包。
- source-viewer path traversal 等仅剩的扩展覆盖缺口能在 proof frontier 中被自然发现。

在以上指标通过前，不应把 R124 的结果包装成成功基线。
