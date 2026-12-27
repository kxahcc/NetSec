# 原理解释

原理解释帮助读者建立正确心智模型：系统为何这样分层，谁拥有决策权，哪些状态是权威，
以及为什么某些看似简单的捷径会破坏安全或可恢复性。

- [产品与架构](architecture.md)：核心 Runtime、能力包、产品服务、执行环境与前端的关系。
- [Agent 决策与平台权威](agent-control-and-authority.md)：模型负责探索，平台负责边界、证据、清理与交付。
- [上下文、缓存与压缩](context-cache-and-compaction.md)：稳定前缀、append-only 历史、高水位压缩和成本控制。
- [证据、判定与报告](evidence-verification-and-reports.md)：Observation、Artifact、Evidence、Verdict、Finding 与报告链。
- [知识、图与记忆](knowledge-graph-and-memory.md)：默认 BM25、可选混合/图检索与长期记忆隔离。
- [安全边界与授权模型](security-boundaries.md)：Scope、RoE、审批、副作用清理、单管理员与无静默回退。

需要具体操作时回到 [操作指南](../how-to/README.md)；需要精确字段时查看 [参考资料](../reference/README.md)。

