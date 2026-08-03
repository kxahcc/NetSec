# NetSec Agent V2 动态多 Agent 与工具执行增强设计

> 本文是让 Agent 真正可用的增强设计稿，面向实现者，也是后续部署/验收的对照基线。
> 目标：在保留现有“LangGraph 固定状态机 + Worker Pool 角色任务 + PolicyEngine + 证据门禁”
> 的基础上，补齐成熟 Agent 必须具备的动态协作能力，同时保持 V2 比通用 Agent 更强的
> 授权边界、审计与持久化特性。

## 1. 设计原则

1. **不另起炉灶**。动态子 Agent 复用现有 Runtime Task、会话、事件、Checkpoint 与
   Evidence 体系，只新增一层“Agent 协作图”投影与 6 个协作工具。
2. **安全边界随任务继承**。子 Agent 创建时继承父任务的 `ScopePolicySnapshot`、风险模式、
   预算与证据命名空间；子 Agent 超出父授权的工具调用仍被 PolicyEngine 直接 block，
   而不是靠提示词约束。
3. **事件即真相**。Agent 图的注册、状态、消息、完成、停止全部落为 `agent_graph.*`
   事件；Agent 树是这些事件的投影，重启后可从事件流完整恢复，不需要单独的
   易失内存状态。
4. **等待不烧钱**。`agent_wait` 采用 Strix 的 park 语义：父 Agent 挂起时释放租约、
   不消耗模型 token；子 Agent 完成或消息到达时把父任务唤醒为可认领状态。
5. **确定性通道与 LLM 通道分开治理**。bootstrap 确定性命令继续用声明式命令策略
   （超时、目标类型、解析器、可回退动作），失败不当作终态；LLM 驱动的工具调用保持
   开放 shell + 策略门禁，不用二进制白名单限制模型能力。

## 2. 现状与缺口（对应本次增强依据）

| 缺陷 | 现状 | 本次增强 |
| --- | --- | --- |
| 白名单/能力边界 | `passive_runner` 只允许 subfinder/amass/dig；bootstrap 失败记为 warning 后结束 | 声明式命令策略 + 失败可回退 LLM；LLM 通道保持 `kali_bash_exec`/`target_shell_command` 开放 shell + 策略门禁 |
| 动态子 Agent | 节点/角色编译期固定，LLM 不能自行拆任务 | `agent_spawn` 创建带 `parent_task_id` 的子任务，继承父授权 |
| Agent 间消息 | 无 send/wait/completion 语义 | `agent_send_message` / `agent_wait` / `agent_finish` |
| 全局 Agent 图可观测 | Web 只显示当前 worker | `agent_view_graph` + Cockpit Agent 树面板 |
| 生命周期 | 无结构化收尾/停止子树 | `agent_finish`（完成报告注入父会话）、`agent_stop`（级联停止） |
| 持久化恢复 | 任务树有 parent_task_id，但无图快照 | `agent_graph.*` 事件投影，重启自动恢复 |

## 3. 数据模型（事件驱动的投影）

### 3.1 事件类型（全部写入 `control_plane_events`）

| event_type | payload 要点 | 语义 |
| --- | --- | --- |
| `agent_graph.registered` | `agent_id, parent_id, name, role, worker_kind, task_id, skills, objective, scope_snapshot_id, risk_mode, metadata` | 注册一个动态 Agent 节点 |
| `agent_graph.status_changed` | `agent_id, status, reason` | running/waiting/completed/stopped/failed |
| `agent_graph.message_delivered` | `message_id, target_agent_id, from_agent_id, message_type, priority, content` | 投递到目标收件箱，目标 pending +1 |
| `agent_graph.message_consumed` | `message_id, target_agent_id` | 目标消费消息，pending -1 |
| `agent_graph.completed` | `agent_id, success, result_summary, findings, recommendations, task_id` | 子 Agent 完成，完成报告同时作为 message_delivered 投递给父 |
| `agent_graph.stopped` | `agent_id, cascade, reason` | 停止节点（cascade 时级联后代） |

### 3.2 投影模型（`agent_graph.py`）

- `AgentGraphAgent`：`agent_id, parent_id, name, role, worker_kind, task_id, skills,
  objective, status, pending_message_count, created_at, updated_at, metadata`
- `AgentGraphMessage`：`message_id, target_agent_id, from_agent_id, message_type,
  priority, content, delivered_at, consumed_at`
- `AgentGraphSnapshot`：`engagement_id, generated_at, agents, messages, roots, summary`
  （summary 含 total/running/waiting/completed/stopped/failed 计数）

投影规则：
- `registered` 建节点；`status_changed` 覆盖状态；
- `message_delivered` 追加消息并让目标 `pending_message_count += 1`；
- `message_consumed` 标记消费并 `pending_message_count -= 1`；
- `completed` 同时写入完成报告消息（from=子 Agent, type=completion, priority=high）；
- `stopped` 标记节点，cascade 时把后代按“叶子优先”全部停止。

## 4. 6 个协作工具（Tool Registry 内建 internal 工具）

统一由 `agent_worker_runner._call_tool_runtime` 分发，走控制面 HTTP 端点执行，
结果走现有 `ToolRuntimeCallResult` / Evidence 流程。

### 4.1 `agent_view_graph`

- 参数：无。
- 返回：缩进树 + 状态计数（`graph_structure`, `summary`），当前 Agent 标记 `-> you`。
- 用途：任何 Agent 在 spawn 前先查树，避免重复创建专家。

### 4.2 `agent_spawn`

- 参数：`name`, `task`, `skills`（1-3 个，最多 5）, `inherit_context`（默认 true）。
- 行为：
  1. 校验 skills 存在且 approved；
  2. 以当前任务为父，创建 `agent_runtime.task_created` 事件（`parent_task_id`、
     `agent_role=web_asset_intelligence` 或按技能映射、`worker_kind=subagent`、
     继承父 `scope_snapshot_id/risk_mode/budget` 到 metadata）；
  3. 追加 `agent_graph.registered`；
  4. 返回 `{agent_id, name, parent_id, task_id, status}`。
- 子 Agent 首次上下文由父的 collapsed 历史（最近 N 轮事件摘要）构造，避免把整个父
  会话塞进子上下文。

### 4.3 `agent_send_message`

- 参数：`target_agent_id`, `message`, `message_type`(query/instruction/information),
  `priority`(low/normal/high/urgent)。
- 行为：追加 `agent_graph.message_delivered`；若目标任务处于 `waiting_agent`，
  同步更新目标任务状态为 `ready`（`agent_runtime.task_updated`），使 Worker 可重新认领。

### 4.4 `agent_wait`

- 参数：`reason`, `timeout_seconds`（默认 600，仅上限）。
- 行为：
  - 已有待收消息：消费并返回 `wait_outcome=message_arrived` + 消息列表；
  - 无消息：更新当前任务为 `waiting_agent`（metadata 记 `agent_wait_reason`）、
    返回 `wait_outcome=waiting`，Runner 结束本段执行并释放租约；
  - 消息到达后任务变回 `ready`，由 daemon 重新认领，模型下一轮直接看到消息。

### 4.5 `agent_finish`

- 参数：`result_summary`, `findings`, `success`, `report_to_parent`(默认 true),
  `final_recommendations`。
- 行为：
  1. 写 `agent_graph.completed`；
  2. 若 `report_to_parent`，追加 `agent_graph.message_delivered`（type=completion,
     priority=high）给父，父任务唤醒；
  3. 更新当前任务 `completed`；
  4. 根 Agent 禁止调用（返回错误，提示使用 `report`/阶段收尾）。

### 4.6 `agent_stop`

- 参数：`target_agent_id`, `cascade`(默认 true), `reason`。
- 行为：写 `agent_graph.stopped`，cascade 时叶子优先停止后代；相关任务置
  `cancelled` 或 `deferred`，租约释放。

## 5. 状态机与任务认领改动

1. `AgentRuntimeTaskStatus` 增加 `waiting_agent`。
2. `claimable_task_from_snapshot` / `claimable_task_for_scheduler_tick`：
   - `waiting_agent` 且 `metadata.agent_pending_messages > 0` → 可认领（唤醒）；
   - `waiting_agent` 无消息 → 跳过，不消耗 Worker。
3. Runner 工具循环：识别 `waiting_agent` 工具结果后按 `waiting_user` 同路径结束本段
   （`_post_tool_loop_turn(status="waiting_agent", update_task=True, release_lease=True)`）。
4. `_run_claimed_task_impl` 把 `waiting_agent` 计入“非失败终态”。

## 6. API 与 Web

### 6.1 后端端点

| 方法/路径 | 用途 |
| --- | --- |
| `GET /engagements/{id}/agent-graph` | 返回 `AgentGraphSnapshot` |
| `POST /engagements/{id}/agent-graph/agents` | 创建子 Agent（operator/agent 均可触发） |
| `POST /engagements/{id}/agent-graph/agents/{aid}:message` | 投递消息 |
| `POST /engagements/{id}/agent-graph/agents/{aid}:wait` | park/唤醒 |
| `POST /engagements/{id}/agent-graph/agents/{aid}:finish` | 完成 + 报告 |
| `POST /engagements/{id}/agent-graph/agents/{aid}:stop` | 停止（级联） |

### 6.2 Web Cockpit

在任务右侧面板新增“Agent 协作图”卡片：
- 树形展示父子关系、状态圆点（running 蓝 / waiting 黄 / completed 绿 / failed 红）；
- 节点显示待处理消息数；点击节点可查看该 Agent 的事件摘要；
- 事件流对话中直接呈现 `agent_graph.message_delivered` / `agent_graph.completed`
  摘要（“子 Agent X 已完成，摘要：…”）。

## 7. 确定性通道声明式策略（短期一并落地）

`passive_runner` 的二进制名单升级为声明式命令策略：

```yaml
passive_commands:
  - name: subfinder
    binary: subfinder
    timeout_seconds: 600
    target: domain
    parser: subfinder_jsonl
    fallback: [amass_passive, llm_kali_bash]
  - name: dns_dig
    binary: dig
    timeout_seconds: 30
    target: host
    parser: dig_answer
    fallback: [llm_kali_bash]
```

- 命令失败/超时/缺二进制时：先尝试同策略内 fallback；无可用 fallback 时把结构化
  blocker 交给 LLM，由 LLM 用 `kali_bash_exec` 自行处理，不再把“名单未覆盖”当终态。
- 本轮实现以最小改动落地：保留默认名单，同时让 bootstrap 失败把 `repair_hint`
  与 `fallback_hint` 写入结果，供 Supervisor 直接驱动 LLM 补救。

## 8. 验收标准

1. 单元测试：Agent 图投影（注册/消息/完成/停止/消费）、waiting_agent 认领逻辑、
   Tool Registry 6 个协作工具契约。
2. 离线流程测试：spawn → child 完成 → 父收到 completion 消息 → 父唤醒 → 父继续。
3. Web：Cockpit 右侧能看到 Agent 树与状态变化，对话流能看到子 Agent 完成摘要。
4. Kali 实测：一个任务中 Supervisor 拆出子 Agent，子 Agent 使用受限工具集并在
   授权范围内工作，父 Agent 等待后收到结构化报告。

## 9. 后续（中期，不在本轮实现范围）

- Kali Docker 沙箱执行后端（`kali_bash_exec` 接沙箱）+ 双层策略校验；
- 按美元/按 token 预算 hooks，替换 max_turns 硬编码；工具等待时长由 LLM 选 wait/timeout，
  系统只设上限；
- bootstrap 命令策略完全配置文件化，加新工具零改码；
- 跨 Host 攻击链执行编排（pivot/横向）与 Burp Pro/旁路代理接入。
