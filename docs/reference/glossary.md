# 术语表

| 术语 | 定义 |
| --- | --- |
| Project | 长期授权、RoE、资源策略、材料和累计结果边界 |
| Config Snapshot | 项目授权/资源策略变更生成的不可变配置版本 |
| WorkSession | 项目中的持续工作上下文，分为 `agent_chat` 与 `professional_task` |
| Run | 一次冻结配置的执行实例，所有事件、证据、产物和报告归属于它 |
| Sustained Operation | 在多个 bounded Run 之间持续跟踪目标的有界操作协调器 |
| Preset | 任务起始配置与交付语境，不替代模型探索 |
| Role | Agent 角色与能力/委派边界 |
| AgentInstance | Run 中根 Agent 或子 Agent 的实例身份 |
| Capability | 模型可发现的工具合同，带 scope、effect class、输入/输出与证据约束 |
| Capability Pack | 组织一组 capability 及其 provider 的扩展包 |
| Adapter | 为特定任务/benchmark 提供目标绑定、执行上下文或官方 Evaluator 的声明式适配层 |
| Environment Profile | Shell、二进制、浏览器、Python 与 workspace 的运行位置和边界 |
| Target Context | `lab`、`live`、`competition` 等目标授权语境 |
| Scope / RoE | 授权目标集合与操作约束；任何执行都要经过规范化 Scope 与 RoE 检查 |
| Action | 模型提出的 typed 行动；必须经过平台执行合同 |
| Observation | 工具/环境返回的结构化观察，不等同于 Evidence |
| Artifact | 不可变的原始文件或输出，带哈希、来源和存储位置 |
| Evidence | 绑定目标、观察、产物和时间身份的证明对象 |
| Claim | 模型提交的主张或结果声明，需要证据与判定 |
| Verdict | 独立 Judge 对 claim/evidence 是否支持的判定 |
| Finding | 经证据与判定收口后的 canonical 结果 |
| Report | 由报告块组成、保留来源与哈希的最终交付；正文可含明确 fallback |
| Execution Budget | 成本、未缓存 Token、总 Token、工具调用和步数上限 |
| Hybrid Retrieval | 显式启用的 BM25 + 向量/图/外部检索组合；默认不是它 |
| Memory Layer | working、session、project 和 agent-scoped 等长期记忆层，受单调策略约束 |
| Readiness | 执行环境与依赖的真实可用/未验证/不可用状态 |

