# 上下文、缓存与压缩

Runtime V3 的上下文系统同时服务三个目标：模型推理质量、长任务可恢复性和 Provider 缓存命中率。
上下文窗口是上限，不是每次都要填满的目标。

## 稳定前缀与追加历史

每个 AgentInstance 的 system/scope/prompt prefix 保持稳定，同一 session 的模型调用尽量复用相同前缀。
Tool Schema、Skill 和方法提示使用明确激活状态，不通过反复改写历史 transcript 来“省 Token”。

历史以 append-only 方式增长；工具原始大输出进入 Artifact，上下文中保留可追溯摘要和 Evidence/Artifact
指针。这样主提示不会因为一次大日志而在每轮重写。

## 为什么需要预算和压缩控制

即使两个模型的窗口都写 1M，Provider 对大上下文的缓存策略、延迟和成本也不同。V3 使用显式上下文
档案与水位：

- 900K 档案的 Host transcript watermark 不低于 `316,800` tokens；
- 1M 档案的 watermark 不低于 `320,000` tokens；
- compaction target ratio 不高于 `0.25`；
- 单 Run 禁止通过任意填写“伪上下文值”破坏这些不变量。

压缩是例外事件，要有单一、稳定的 compaction root；稳定前缀与历史身份不能因局部优化被反复改写。

## 缓存优先的设计

- 系统与项目 Scope 使用稳定格式和确定顺序；
- 动态状态只在尾部 appended block 更新；
- Evidence、Observation 与 Artifact 以引用形式进入上下文；
- 缓存命中率和未缓存 Token 分别记账，不能把总输入 Token 都当缓存命中；
- steady-state cache 的目标基线由离线 gate 与持续运行指标约束，实际值在 Run/analytics 中展示。

## 压力与恢复

长任务、Rebalance、压缩与恢复都必须从持久化事件重建同一状态。上下文达到高水位时，平台生成明确
摘要边界并保留指针，不能截断到不可恢复的任意中间位置。相关合同见
[h-m4-context-compaction-design.md](../design/h-m4-context-compaction-design.md) 和
[06-context-memory-and-trust.md](../runtime-v3-contracts/06-context-memory-and-trust.md)。

