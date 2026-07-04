# Agent CLI与用户交互设计

版本：v0.4  
日期：2026-06-25  
状态：当前 CLI 说明 + operator 入口设计

## 1. 设计目标

这个项目最终要像一个真正的 Agent CLI，而不是一组测试脚本。用户应该能在命令行完成:

- 选择目标来源;
- 切换风险模式;
- 切换模型 provider;
- 查看阶段进度;
- 处理人工确认点;
- 读取 run 状态、session、checkpoint、transcript;
- 恢复中断任务;
- 导出报告。

## 2. 当前实现

`agent/cli.py` 仍然用 `argparse`，但已经具备基础 operator surface:

- `run`
- `runs list/show/overview/context/session/checkpoints/transcript/resume`
- `list-tools`
- `dry-run-tool`
- `run-tool`
- `ask-once`
- `doctor`
- `config validate`

这些命令已经能:

- 读取工具注册表;
- 做单轮 DeepSeek/Provider 工具选择;
- 跑完整 harness loop;
- 查看历史 run 状态;
- 查看 session 索引、checkpoint、transcript;
- 从 checkpoint 恢复同一个 run。

## 3. 交互模型

### 3.1 目标输入

当前支持三类入口:

- `--target`: 直接指定目标;
- `--manifest`: 从清单读取目标;
- `--authorized-scope`: 先发现，再让用户选目标。

bounded discovery 模式下，如果出现多个候选，CLI 会要求用户确认，不会自动替用户决定。`--interactive-target` 会在终端里显示候选、评分、端口和理由，然后让用户输入编号或 IP。

### 3.2 风险模式

CLI 暴露的模式与策略层一致:

- `safe_recon`
- `standard_verify`
- `rce_confirm`
- `impact_confirm`
- `full_lab`

模式不是 UI 装饰，它会真正改变策略层的允许范围和门控要求。

### 3.3 模型切换

当前主线是 DeepSeek，但 CLI 已能覆盖 provider 参数:

- `--provider`
- `--model`
- `--base-url`
- `--api-path`
- `--auth-env`

这套覆盖参数会进入 provider factory，不在 CLI 里硬写模型分支。

## 4. 运行管理

`runs` 子命令已经覆盖:

- `runs list`
- `runs show`
- `runs overview`
- `runs context`
- `runs session`
- `runs checkpoints`
- `runs transcript`
- `runs verify`
- `runs status`
- `runs resume`

其中 `runs status` 是当前最接近 operator 面板的入口，它会显示:

- mode / planner / phase;
- provider / model / endpoint;
- 目标与确认状态;
- 成功级别;
- checkpoint 数量;
- snapshot 完整性;
- metadata snapshot 路径。

## 5. CLI 和核心边界

CLI 只负责:

- 收集参数;
- 展示状态;
- 请求确认;
- 触发 orchestrator;
- 读取 run 结果。

CLI 不能:

- 绕过 PolicyEngine;
- 绕过 Executor;
- 直接拼 shell 命令执行;
- 直接替模型做阶段决策。

真正的行为控制必须始终经过 harness。

## 6. 持久化视角

CLI 现在能读到的恢复信息来自 `SessionStore`:

- session 索引;
- transcript;
- checkpoints;
- snapshot 完整性;
- provider / model / endpoint 元信息。

这意味着 CLI 不只是打印 `run-state.json`，而是能把一次运行的恢复证据链分层查看。

## 7. 当前缺口

- 还没有 Rich/Textual 进度面板;
- 还没有真正的全交互式目标选择 UI;
- transcript replay 还没落地;
- `runs abort` / `runs export` 还没做;
- 还没有把恢复状态做成完整的 TUI 工作流。

## 8. 未来验收标准

一个合格的 CLI 至少要做到:

1. 用户不需要手写内部 JSON 才能运行完整测试;
2. 用户能直观看到阶段、目标、模式、门控和报告;
3. 中断后能恢复;
4. 多目标时会明确要求用户选一个;
5. 高风险动作前会停下来问人;
6. 仍然保持脚本化可复现。
