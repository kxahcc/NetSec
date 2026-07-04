# LLM-first Agent架构与重构计划

版本：v0.4  
日期：2026-06-25  
状态：主线架构与重构锚点

## 1. 目标

本项目的核心不是固定扫描脚本，而是一个由 LLM 主导的本地渗透测试 Agent。它必须能在授权的 Kali + Windows 虚拟机实验室里，依据当前证据、风险模式、用户确认和工具反馈，自主决定下一步工具、参数和阶段。

普通 IP 网络对照组的目标已经明确: 先让 Agent 完成发现、枚举、假设、验证、门控和报告闭环；后续再与 CoLoR 的扫描终止现象做比较。

## 2. 当前已经落地的实现

- `agent/core/orchestrator.py`: 主循环、目标输入、LLM 调用、工具执行、状态推进、checkpoint。
- `agent/core/context.py` 与 `agent/core/memory.py`: 面向模型的压缩上下文与 salience-ranked 记忆窗口。
- `agent/core/tool_registry.py`: 从 YAML 工具清单生成 function-calling schema。
- `agent/core/policy.py` 与 `agent/core/executor.py`: 范围校验、模式门控、参数约束、命令执行与证据落盘。
- `agent/core/observer.py`、`agent/core/parsers.py` 与 `agent/core/tool_output_analyst.py`: parser 做第一层结构化抽取；Tool Output Analyst 对高价值/不确定输出做 LLM 辅助二次判读；Observer 合并 findings 并更新假设、攻击路径和成功级别。
- `agent/storage/evidence.py` 与 `agent/reports/writer.py`: 运行目录、timeline、报告、证据文件。
- `agent/storage/session.py`: transcript、snapshot、metadata hash、checkpoint 和 resume 所需索引。
- `agent/llm/deepseek.py`、`agent/llm/ollama.py`、`agent/llm/factory.py`: provider factory 已接通，DeepSeek 是主线，Ollama/DeepHat 可作为兼容目标。
- `agent/cli.py`: 基础 operator 入口，支持 provider 覆盖、interactive target、runs/status/session/resume。

## 3. 架构原则

```text
CLI / TUI
  -> Run Orchestrator / Harness
  -> Context Pack / Memory / Prompt Pack
  -> LLM Planner / Critic
  -> Policy & Scope Guard / Human Gate
  -> Tool Registry / Executor / Parser / Tool Output Analyst / Observer
  -> Evidence Store / Session Store / Report Writer
```

Planner、Critic、Executor、Tool Output Analyst、Observer 是逻辑角色。当前实现采用“主 Planner + 受控辅助 LLM 角色 + Python harness”的方式: LLM 负责决策与高价值输出判读，Python 负责约束、执行、第一层解析、记忆和审计。

## 4. 设计与实现方式

| 层 | 当前实现 | 为什么这样做 | 后续方向 |
| --- | --- | --- | --- |
| 模型接入 | provider factory + `DeepSeekProvider` / `OllamaProvider` | 先稳定主线，再提供同形替换 | 继续抽统一 `LLMProvider` 接口与运行时上下文 |
| 上下文管理 | 自定义 salience-ranked window，带去重和阶段摘要 | 比全量历史更省 token | 后续可加更强摘要器或检索层 |
| 工具调用 | DeepSeek tools schema + Tool Registry | 让模型直接选择工具和参数 | 同一注册表再导出 MCP / skills |
| 命令执行 | 每个工具一个 Python command builder | 不拼 shell 字符串，风险更可控 | 为 Metasploit 等重工具补 RPC / 状态适配 |
| 输出解析 | 手写 regex / JSON / 行级解析 + Tool Output Analyst 二次判读 | 静态 parser 可审计但容易漏掉格式变体，LLM 适合读原始输出中的关键事实 | 对稳定格式继续补 parser，对复杂输出保留 LLM-assisted extraction |
| 状态持久化 | run-state / timeline / evidence / report / session / checkpoint / metadata hashes | 可回放、可审计、可恢复证据链 | 增加完整 transcript replay |
| CLI | `argparse` + provider 覆盖 + interactive target | 依赖少、跨环境稳 | 逐步补 Rich / Textual 交互层 |

## 5. 运行闭环

每一轮运行都应遵循下面的闭环，而不是固定流水线:

1. 读取当前 RunIntent、Scope、阶段、已知服务和失败历史。
2. 将压缩后的决策上下文送入 LLM。
3. 由模型返回工具调用或控制 JSON。
4. 通过 PolicyEngine 校验目标、模式、风险和人工门控。
5. 由 Executor 构造并执行命令，或在 dry-run 下只产生命令计划。
6. Parser 先产出第一层 `parsed_findings`；高价值或不确定输出交给 Tool Output Analyst 二次判读。
7. 由 Observer 合并结果、更新候选目标、服务、假设和成功级别。
8. 由 SessionStore 记录 transcript、tool feedback、metadata 和 checkpoint。
9. 由 Memory / Context 压缩本轮结果，进入下一轮。

当前 heuristic 路径保留为测试或救援分支，不应成为默认 `run` 行为。

## 6. 当前边界与待办

- 目标输入已支持 `--target`、`--manifest`、`--authorized-scope` 三种来源。
- 多候选目标时必须回到用户确认。
- RCE、Crash、影响验证需要专门模式和人工门控。
- provider factory 已落地，但统一 `LLMProvider` 还可继续抽象。
- transcript replay 还没实现。
- 当前已有基础 resume: 从 checkpoint 读取 `RunState`，重建 scope 和 decision context，继续 LLM-first loop。
- 当前 CLI 仍是 `argparse`，TUI 只是规划，不是实现。

## 7. 重构顺序

1. 把现有设计文档全部对齐为“现状 + 待办”口径。
2. 继续补齐会话持久化与恢复，尤其是 transcript replay。
3. 提升 CLI 为更像 operator surface 的入口。
4. 补统一 provider 接口，再接本地模型替换体验。
5. 将工具注册表逐步外化到 MCP / skills。
6. 再继续扩展 Metasploit、RCE、Crash 等高风险能力。
