# NetSec Agent V2 r40 验收审计与修复记录

日期：2026-11-04

## 1. 当前样本

- Engagement：`eng_d720b4ce7f0a4c058b88`
- Host run：`host_asset_url_ea12ecbbec448852786b_handoff_e9c53696be3898d1`
- r40 是远端重启后的 checkpoint 恢复样本，不是干净的最终验收样本。
- 历史状态曾记为 `succeeded`，但工作台仍有 3 个完成阻断项；新版评分卡已用 `C06` 明确判为失败。

## 2. A–K 读数

修复后评分卡总分：`0.6625`，总体 `FAIL`。

| 维度 | 结果 | 主要读数 |
| --- | --- | --- |
| A 授权、Scope 与输入契约 | PASS | scope snapshot 与目标绑定存在 |
| B Recon 与阶段交接 | PASS | Stage 1 → Host 交接完成 |
| C Host 会话完整性 | FAIL | `C06`：Host 报 succeeded，但 workspace completion 仍拒绝完成 |
| D 假设与模型决策 | FAIL | 假设闭合率 0.70；2 条假设从未测试 |
| E 工具、技能、知识与 MCP | WARN | 3 次无效参数；未使用 Skill |
| F 证据与归因 | PASS | artifact 可解析率 0.952；证据归属通过 |
| G Judge 与结算 | PASS | 账本、报告和导出同源 |
| H 覆盖与业务结果 | FAIL | 输入覆盖 28.3%，端点覆盖 67.4%；42 个输入未判读、10 个端点未访问 |
| I 报告质量 | FAIL | confirmed 字段最小完整率 0.667；报告仍为 draft |
| J 上下文与效率 | FAIL | cache 57.2%，prompt 中位数 18,387，11 次压缩，63 turns / 70 Host model calls |
| K 前端与可运维性 | PASS | report/events/runtime API 延迟均在阈值内 |

业务结果：6 条 confirmed、6 个类别，包括命令注入、SQLi、路径穿越、存储型 XSS、敏感信息泄露和管理面暴露。

## 3. 已定位并修复的结构问题

### 3.1 启动模式错误

CLI 与 ServerSettings 默认是 `projection`。服务看似 online，但 daemon 只观察、不认领任务。默认已改为 `execution`，并且无环境变量冷启动验证通过。

### 3.2 租约恢复与 active 调度

- `ready + released lease` 的 Host task 现在会清除残留租约并重新可认领。
- 有 running Host 的项目不再受空闲退避或 finished latch 限制。
- daemon 暴露 raw / eligible engagement count 与 running Host count，避免“看似在线但不工作”。

### 3.3 部分完成伪装成成功

- settlement 阶段 `record_state` 不再被 open obligation 卡死；覆盖事实仍不能决定义务结论。
- 合约修复耗尽或覆盖未完成时终态降为 `budget_exhausted`。
- `finished + partial_* coverage_disposition` 现在被 API 拒绝。
- 退出前增加一致性守卫：只要仍有 open obligation 或覆盖缺口，就不能以 `finished` 返回。
- 验收评分卡增加 `C06`，读取 Host 终态与 workspace completion 的一致性。

### 3.4 提示缓存与上下文

- settlement 不再替换整段 system prompt 或移除全部工具 schema；稳定前缀在 proof/settlement 间保持一致。
- settlement 规则移到动态尾部，功能和策略边界不变。
- `resource_read` 在 transcript 中的单次内容上限从 6,000 收紧到 3,000 字符；完整数据仍可分段或 grep 读取。
- Host 策略补充独立工具调用批量规则，避免每个探针独占一次模型回合。

### 3.5 机械工具错误

- call-level `reason` 自动补入工具 arguments，满足统一 schema。
- 有显式 Cookie/Cookie jar 的认证会话不再强制要求 username。

### 3.6 报告字段

- confirmed finding 的 model-authored `description` 改为必填。
- 补齐 `sensitive_data_exposure` 与 `exposure_of_administrative_interface` 的中文类别名称。

### 3.7 Skill 与 MCP 载荷

- 根因不是模型偏好，而是 Host 的六工具 allow-list 在发送给 provider 前过滤掉了全部 Skill 和 `external_mcp:*`。
- Host 现在复用 `host_pentest` 的 resident-core 单一声明，直接载荷包含：
  - `skill_search` / `skill_suggest` / `skill_chain` / `skill_load` / `skill_unload`
  - `knowledge_search`
  - SQLi、XSS、枚举、Nuclei、浏览器等专业验证器
  - 最多 4 个已批准 MCP 直接工具；其余 MCP 仍可经 `tool_search` / `tool_call` 发现
- 使用真实远端 MCP 配置复算后，Host provider 载荷从 6 个恢复到 26 个，其中 5 个 Skill 工具、4 个 MCP 工具。

## 4. 关键提交

- `68bbc1953` rearm ready host tasks with stale leases
- `38fcbdf20` poll active host runs without idle backoff
- `2f6c4e10c` expose daemon engagement scope readings
- `34844d75f` default embedded worker to execution
- `1c189677e` stop reporting partial coverage as success
- `18a8757a2` keep host prompt cache stable through settlement
- `c6f82d49c` reject partial host coverage as success
- `b74e79ee5` normalize authenticated HTTP probe arguments
- `577b8233a` batch independent host probes
- `6faa88ed1` restore skills and mcp in host payload

## 5. 本轮验证

- Host target context / loop / worker：172 passed
- Host 合同、验收路径、报告证据链：97 passed
- 工具适配、registry/executor、tool gateway：180 passed
- 全量 guard：143 passed
- 关键改动 Ruff：通过
- 远端 130 项 Host/验收定向回归：通过
- 远端冷启动：`execution`，health OK，无活动 lease / ready task，DVWA HTTP 200

## 6. 下一次 run 必须验证

1. 不再出现 `succeeded + workspace incomplete`；部分完成必须显示为 `budget_exhausted`。
2. 覆盖缺口存在时，模型能在 settlement 中通过 `record_state` 落 applicability / surface disposition，而不是连续触发合约修复耗尽。
3. 输入/端点覆盖目标：至少 85% tested/probed；所有未测单元必须有证据支持的 disposition。
4. cache hit ≥ 85%，prompt median ≤ 16K，compaction ≤ 2，Host turns ≤ 40，Host model calls ≤ 45。
5. confirmed findings ≥ 6、类别 ≥ 5，且每条 finding 都有 model-authored title / description / risk / impact / PoC / remediation。
6. 报告必须从 draft 正常进入 final，且报告、账本、CSV/API 三者同源。
7. 结束后 active task / active lease 必须为 0，不得出现重复 run-agent 或终态复活。

## 7. 工作区约束

以下 7 个无关 Skill 删除保持未提交：

- 3 个 `OWASP_WSTG_4.2` Skill
- 4 个 MITRE ATT&CK Skill

没有为本任务会话挂 heartbeat automation。
