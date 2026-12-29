# ADR-0003 证明图工作记忆与义务投影

## 状态

已确认，适用于 Runtime V3.1.4-A/B 的证明图工作记忆与有界义务前沿。

## 背景

长时限安全任务中，线性 recent 窗口和按时间排序的证据指针会被噪声、重复工具输出和新 artifact 污染，
导致早期已验证事实、官方部分进度和未清理副作用离开工作记忆。历史 transcript 又不能每步重写，
否则会破坏 append-only 和 provider prompt cache。

## 决策

1. 从 durable Observation/Evidence/Artifact/Verdict/Finding/Evaluator 投影只读证明图，不建立第二
   事实库；
2. 从任务合同派生官方完成、必需证据、覆盖缺口、pending mutation cleanup 和通用证据义务；
3. 在 `mode: proof_graph` 下以确定性价值函数选择 bounded recent observations 与 evidence pointers，
   无条件保留最近尾部和 canonical evidence；
4. 模型只看到自然语言开放条件、已验证事实和下一步证据检查，不看到内部 ID/hash；
5. 默认保持 legacy，策略显式启用；非法策略回退 legacy，不影响 Run 正确性；
6. 只记录无正文的节点/边/义务计数用于 A/B，不把启发式排序写成真实能力提升。
7. 3.1.4-B 允许模型在 `reflect` 可选参数中提交有界 AND/OR 证明义务树；模型只能提出标签、
   父子关系、AND/OR、priority/focus 与受限验证信号，所有 satisfied 状态只由 durable
   evidence、accepted finding、官方完成和 cleanup 状态计算；
8. 平台以确定性 best-first 前沿排序当前可验证叶节点并限制数量；不宣称 MCTS、学习型策略或
   分支执行隔离，模型提案不能关闭基础义务、官方终态或清理门禁。

## 选择原因

- 保留 prompt cache 与 append-only 历史，同时解决证明债务丢失；
- 官方/判定/证据关系可检查、可回放，明显强于文本相似度或模型自述相关性；
- 不改 Kernel、事件真值、预算或终态，风险局限在上下文选择；
- 为后续 AND/OR 证明义务搜索提供稳定数据面，避免先做复杂搜索却没有可靠图。

## 其他考虑过的方案

- 每步重写 transcript 或按重要性删消息：破坏缓存和可恢复性，否决；
- 只按向量相似度检索旧证据：可能召回语义相近但未验证/旧代次噪声，否决作为权威来源；
- 一步实现 MCTS 或学习型图策略：缺少校准与稳定图数据面，风险和复杂度不成比例，延后；
- 直接把内部 obligation/evidence ID 暴露给模型：违反动作/上下文边界且易产生内部标泄漏，否决。

## 影响与限制

- 首版只实现确定性 AND 型基础义务，不声称完整 AND/OR 搜索；
- 评分权重是透明启发式，需要通过后续同模型 A/B 校准；
- 图截断不能删除 canonical event/evidence；选择器只影响有限工作记忆；
- 若投影异常必须回退 legacy，不能把上下文优化失败写成任务成功或失败。

## 相关实现

- `agent/harness/proof_graph.py`
- `agent/harness/proof_search.py`
- `agent/harness/context.py`
- `agent/providers/model_runtime.py`
- `agent/providers/model_tools.py`
- `agent/kernel/control_tool_registry.py`
- `agent/harness/harness_context.py`
- `packages/contracts/netsec_runtime_v3_contracts/models.py`
- `packages/contracts/netsec_runtime_v3_contracts/harness_metrics_contracts.py`

## 后续变更及替代关系

后续可在本图投影上增加更强搜索或受控分支执行，但必须保留来源、代次、预算、回滚和官方验证约束。
若改用学习型选择器，仍需保留 legacy A/B 基线和无正文可观察性。
