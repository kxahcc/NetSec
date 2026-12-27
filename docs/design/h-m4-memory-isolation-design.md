# H4.2 四层 Memory、可信提升与隔离设计

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

## 1. 目标与原则

Memory 是平台保存的、带来源的短摘要和事实索引；它不是 RunEvent、Evidence 或 Finding 的替代品。
模型只能看到有界、脱敏、带作用域/来源/时间/可信状态的内存投影；可下钻的原始事实仍在
artifact/evidence 中。实现遵循单一 Kernel 和统一 MemoryPort，不按安全领域或 benchmark 名称
添加分支。

四层作用域固定为：

| 作用域 | 标识来源 | 所有者/可见性 | 允许内容 |
| --- | --- | --- | --- |
| `agent_instance` | `run_id + agent_instance_id` | 当前 AgentInstance 独占；父只拿结构化回执 | 当前子目标、观察摘要、未决问题、证据/artifact 指针 |
| `work_session` | `project_id + work_session_id` | 同一 WorkSession 内的 Run；用户可见 | 任务目标/版本、决定、澄清、平台控制事实 |
| `project` | `project_id` | 项目内只读共享，跨 Session 可见 | 平台/Judge/Verifier 确认的资产、覆盖、资源策略、accepted facts |
| `global_knowledge` | 全局固定 scope | 全局只读、按需检索，不含项目私有事实 | 可复用的安全方法、公开知识/技能索引；默认不自动注入 |

`project_id` 只取自 `metadata.project_id`；`work_session_id` 只取自
`metadata.work_session_id`，Sustained Operation 在创建子 Run 时显式继承该字段。没有显式项目时
的 Run 不写 Project 层；没有显式会话时的 WorkSession 作用域回退到当前 Run，不产生跨 Run 共享。
所有 scope key 使用规范化复合键哈希，
数据库同时保存可读的 `project_id/work_session_id/run_id/agent_instance_id` 供审计。

## 2. 策略与模式

`MemoryProfilePolicy` 的 `mode` 语义：

- `disabled`：不召回、不写入、不提升；Run 仍以事件流/checkpoint 保持自身执行连续性；
- `read`：只读召回，`remember`、`finalize_run` 与 promotion 均不写；
- `read_write`：允许本 Run 的 AgentInstance working memory 写入和成功收口时的受限提升。

无 Agent profile 的直接 Kernel/portable 调用沿用历史兼容默认 `read_write`，但竞技/评测隔离规则
仍优先。`max_records` 是该 Agent 的召回上限，零表示禁用该 profile 的 memory 注入。
每个层有独立 TTL：AgentInstance working memory 默认 1 天，WorkSession 30 天，Project事实
180 天；过期时间写入每条记录，工程配置可通过 `MemoryProfilePolicy` 收紧。

随 H4.2 收口，运行时默认配置采用 SQLite memory 后端并启用 Memory；核心 `main_agent`、五个
Preset 和 19 个领域 Role 的配置均为 `read_write`、`max_records=8`。这不等于开启
Knowledge/RAG：`global_knowledge` 仍默认不自动召回，只在显式 `include_global` 检索时参与，
且竞赛/评测的跨 Run 层仍由运行时关闭。Operator 可通过 profile 配置降为 `read` 或 `disabled`。

### 2.1 项目、会话与 Run 的收窄边界

产品层配置与 Agent Role 能力画像分开拥有。项目配置快照保存
`ProjectMemoryPolicy`（默认模式、召回上限与三类 TTL）；WorkSession 的执行默认值和单次 Run
可用 `MemoryExecutionPolicy` 只声明更小值。会话和 Run 都不能把 `disabled/read/read_write`
提升到更高权限，也不能超过项目的记录数或 TTL 上限，越界请求在启动前拒绝。

Run 启动时按项目默认、会话覆盖、Run 覆盖依次解析上限，再由 Harness 与 Preset/Role 的
memory policy 取严格交集，最终值冻结在 `TaskSpec.agent_profile.memory_policy`。因此角色
能力可以比项目更保守，项目和操作员不能借此提升角色权限；竞赛/评测的跨 Run 隔离仍在其上
独立生效。

项目记忆管理接口只读取同项目记录，默认隐藏已清除墓碑；显式请求可查看脱敏墓碑与按项目过滤
的审计摘要。删除使用平台软删除，保留记录身份和审计但清空摘要、目标与来源引用；该项目下的
任意层记录都只能由所属项目接口清除，跨项目 ID 返回未命中。运行后端关闭时接口明确返回
`backend_enabled=false`，不假装已经持久化。

### 2.2 竞赛/评测隔离

当 `task_outcome_projection(task).requires_official_submission` 为真、任务 profile 的
`target_context=competition`，或 Task metadata 声明 competition 时，默认关闭所有跨 Run 层
（WorkSession、Project、Global）的召回和写入；同一 Run/AgentInstance 的 working memory 仍可
在 `read_write` 下使用，因此恢复和隔离内状态不丢。只有 operator 在 Task metadata 明确设置
`cross_run_memory=true` 时才允许显式跨 Run 记忆，且仍受 mode/scope/证据提升规则约束。

## 3. 写入、可信状态与提升

每条记录包含：内部 `memory_id`、`layer/scope_key`、可读 scope ids、`kind`、脱敏 `target`、
脱敏有界 `summary`、`trust_status`（`candidate`/`confirmed`）、`confidence`、`source_kind`、
`source_ref`、source run/observation/evidence、opaque artifact refs、创建/更新时间、过期时间、
提升来源/原因及删除墓碑。

### 3.1 自动候选

- `remember(task, run_id, observation)` 只在当前 AgentInstance 的 `agent_instance` 层写
  `candidate`，来源是该 observation 的 run/observation/evidence/artifact；不自动跨 Run。
  无 evidence/artifact、无显式 memory 意图且非未决状态的普通观察不落库，避免重复历史。
- Evaluator 反馈和 `submission` 类观察不写 Memory，避免原始提交/flag 进入长期存储；当前
  Run 仍通过 canonical observation 消费 evaluator 反馈。
- 目标/工具文本只以脱敏、截断后的摘要保存；不保存完整 stdout/body、secret、cookie、
  Authorization、密码、API key、私有密钥或 `flag{...}` 形态的提交令牌。

### 3.2 成功收口与提升

- `finalize_run` 仅在 Run 真正 `succeeded` 且 memory mode=`read_write`、非竞赛默认隔离时执行；
  cancel/failed/partial/paused 不产生跨 Run 成功记忆。
- 成功收口写 WorkSession 的 task goal/version 记录（source=platform task contract），以及
  操作员澄清/确认和平台 approval/verification 决定；均为 confirmed、带上限与 TTL。
- Project confirmed fact 只由两类来源产生：当前 Run 中 Judge/Verifier-accepted 且有 evidence
  的 verdict，或平台 J/Verifier/Platform 授权的显式 `promote`。普通 target/tool observation、
  模型 reflection 和未确认文本永远不能直接写 Project 或提升为 platform instruction。
- `promote` 必须声明目标层、确认者、原因和 evidence；Project 提升要求至少一个 evidence id，
  且确认者仅允许 `judge/verifier/platform`。目标层只能为 `work_session/project`，不能从
  一个项目复制到另一个项目，也不能由模型 action 参数控制。
- Global Knowledge/Skill 层通过独立 `remember_global` 目录写入，只接受平台整理的无项目绑定
  条目；自动召回默认 `include_global=false`，只有显式能力/调用方请求时才加入，且不保存
  项目秘密或原始提交。

## 4. 召回、上下文与缓存

Recall 按当前 Task 的 `project_id/work_session_id/run_id/agent_instance_id` 组装可见层：

1. 当前 AgentInstance working memory；
2. 同项目同 WorkSession 的记录；
3. 同项目 Project confirmed facts；
4. 仅在显式 `include_global=true` 时加入 Global Knowledge。

目标过滤只允许 `record.target` 与 `task.target` 相等、两者之一为空，或项目级无 target 记录；
不同项目即使 target 相同也无效。结果按可信确认优先、相关层优先、时间倒序确定性排序并按
`(scope,target,kind,summary)` 去重，总量受 `min(limit, profile.max_records)` 约束。Recall
不会返回已过期或已删除条目。

模型可见投影只含 `scope`、`kind`、`target`、`summary`、`source`、`trust`、`confidence`、
`created_at`、`expires_at`、`artifact_refs` 和计数；不暴露 `memory_id`、source run/observation id、
evidence id 或数据库内部 scope key。Memory 仍位于 Context 动态尾部，不进入 stable prefix，
因此召回变化不重写缓存前缀。

## 5. 删除、过期与审计

- `delete(memory_id, actor, reason)` 是幂等软删除：保留 tombstone 的 id/layer/scope/时间用于
  审计，清空 summary/target/evidence/artifact 引用；`recall` 永久排除。
- `purge_expired(now)` 将 `expires_at <= now` 的活跃记录标记为 expired，清空内容并写 audit；
  每次 recall/write 也在同一连接内清理到期记录，不能靠调用者自觉过滤。
- 写入、提升、过期、删除均写 `runtime_v3_memory_audit`（memory id、layer、scope、action、actor、
  reason、timestamp）；不把 secret 或摘要正文写进 audit。
- SQLite 端口在一个事务内完成记录更新和 audit；重复 observation、重复收口或重复 promotion
  使用确定性 `memory_id + INSERT OR IGNORE` 保持幂等。旧版无 layer/可信字段的 memory 表
  在启动时重建迁移，并把无法证明可信的旧行作为 legacy tombstone 清除内容（连接启用
  `secure_delete`），避免旧原始内容残留或污染新语义。

## 6. 模块归属与验收

- `memory_contracts`（contracts 包）：`MemoryLayer`、`MemoryTrustStatus`、`MemoryRecord`；
- `memory_policy.py`：四层 scope/policy、竞争隔离、脱敏、可信判定与累积投影；
- `memory_store.py`：InMemory/SQLite backend、schema 迁移、过期/删除内容和 audit 存储；
- `memory.py`：RuntimeMemoryPort 的 remember/recall/promote/finalize/delete/expiry 编排；
- `ports.py`：MemoryPort 扩展；`kernel.py` 只调用 3 个 memory helper，不承载策略逻辑；
- `context.py` / `model_runtime.py`：只投影安全字段到动态尾部；
- `delegation.py` / `runtime_v3_execution.py`：子 AgentInstance 获得独立实例 scope，仍共享项目/会话只读层；
- `r0-implementation-roadmap.md` 与整改台账记录 VERIFIED 证据。

| 场景 | 必须证明 |
| --- | --- |
| 四层边界 | instance 仅本实例；session 同项目同会话；project 跨会话只读；global 默认不注入且仅显式请求 |
| 模式策略 | disabled 无读写；read 不死写；read_write 可写候选；max_records 生效 |
| 可信提升 | 未验证 target/tool 不会成 confirmed project fact；project 提升需 evidence+judge/verifier/platform |
| 竞赛隔离 | benchmark/ctf/competition 默认无跨 Run 召回/写入；同一 Run working memory 不泄漏；显式开关仅按策略生效 |
| 成功收口 | succeeded 才写 WorkSession/Project 提升；failed/cancelled/partial/paused 不写跨 Run 成功记忆 |
| 秘密/提交 | token/key/cookie/Authorization/private key/flag 形态与 evaluator 提交不进入存储/召回/model tail |
| 过期删除 | expire/delete 后不可召回，内容清空，audit 完整且幂等 |
| 恢复与迁移 | SQLite 重开保留记录/audit；重复写入不重复；旧表迁移不泄露不可信内容 |
| 上下文缓存 | recalled fields 标注 source/time/scope/trust；不改变 stable prefix/cache hash，不显示内部 ID |

禁止：按安全领域或 benchmark 名写 memory 特判、把 model/action 参数当提升权限、把未验证目标文本
变成 confirmed project fact、把长期记忆塞入 stable system prefix、用过期/删除后的摘要恢复 truth。
