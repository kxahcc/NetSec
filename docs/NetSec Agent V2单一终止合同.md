# NetSec Agent V2 单一终止合同

更新时间：2026-12-03

本文件约束 Host target loop 的终止、启动恢复和证据读取，防止再次出现 R184
“结果仍有效但运行被错误标记为 budget_exhausted”以及“run 已 running 但没有可领取任务”的分裂状态。

## 1. 终止语义

终止状态按事实分域，不得互相替代：

- `finished`：本轮模型工作正常结束，包括 coverage complete、显式低价值延迟和真实 partial。
- `budget_exhausted`：实际 token、工具调用或 engagement allowance 等运行预算真正耗尽。
- `contract_repair_exhausted`：非结算阶段的合同恢复预算耗尽。
- `failed`：运行时、预检或基础设施失败。
- `cancelled`：操作者取消。

结算窗口结束不等同于 token/provider 预算耗尽。只有在目标不可达或硬预算耗尽时，
结算才可进入 `budget_exhausted`；工具冻结后的残余 coverage 应形成真实 partial。

## 2. Partial closeout

结算中的模型拥有以下最终判断：

1. 提交已有证据支持的 claim。
2. 从已有观察记录 applicability/surface disposition。
3. 对无法在工具边界前证明的机制作 evidence-bound explicit deferral。
4. 明确调用 `finish`，接受 partial closeout。

平台不能自动生成 finding，也不能把未证明债务改成完成。平台必须保存：

- 精确 blocking/deferrable debt IDs；
- 未提交的 claim-ready obligation/opportunity IDs；
- 模型给出的 `partial_closeout.unresolved_effect` 和 `risk_rationale`；
- 终止原因和 canonical settlement snapshot。

第一次不安全 `finish` 只产生一次结构化纠正。若模型第二次仍选择 `finish`，或同一结算合同失败
shape 第二次出现，系统关闭为 `finished / truthful_partial_finish`，而不是继续消耗回合或伪造
`budget_exhausted`。

## 3. 合同恢复收敛

- 第一次相同 failure shape：返回一次精确、可执行的 typed correction。
- 第二次相同 failure shape：在结算中必须切换为 truthful partial close。
- workflow correction 属于证据生产能力问题，不按普通格式失败计数。
- marker-only retry、仅改措辞的重复动作不构成策略切换。

## 4. 启动与恢复原子性

- resume checkpoint 授权在 `HostRunRecord` 进入 running 前持久化。
- executor 启动成功但 run-row commit 失败时，scheduler 补偿回原 `prepared` 记录。
- 启动后的 task materialization 或 gate 初始化失败时，调用带 `started_at` 事务令牌的回滚；
  陈旧 worker 不能用过期时间戳回滚其它启动。
- 无法回滚时必须显式取消或失败，禁止留下 `running` 且无可领取任务的孤儿记录。

## 5. 证据地址身份

- 相同 evidence basename 可以同时以 worker run id 和展示 alias 出现。
- 多个 URI 拼写不等于多个真实 artifact；若只有一个候选文件存在，应确定性解析该文件。
- 若存在多个真实文件，禁止按路径顺序猜测，仍返回 not_found/blocked。

## 6. 验收门

R184 形状的离线回放必须覆盖：

- 24 条以上结算债务，第二次 `finish` 成功 partial；
- settlement turn 到期但无硬预算耗尽时，终态为 `finished`；
- claim-ready 未提交身份在终态仍可见；
- 相同合同 failure shape 第二次出现时关闭；
- start token 匹配时回滚为 `prepared`，不匹配时拒绝；
- run-id 连字符/下划线 alias 只有一个真实 artifact 时可解析。

在这些门以及既有 capability、behavior-strict、scorecard replay 全部通过前，不得启动 live run。
