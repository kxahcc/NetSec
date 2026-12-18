# H3.2 Capability/Skill 渐进披露、粘性与未知 Gap 设计

状态：H3.2 实现基线
Authority: [`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`h-m3-base-tools-and-authorization-design.md`](h-m3-base-tools-and-authorization-design.md) D-07

## 1. 目标与边界

H3.2 在 H3.1 resident base tools 之上完成 Capability 与 Skill 的渐进披露。搜索只负责帮助模型
发现候选，激活只改变当前 Run/AgentInstance 可见的附加能力或方法论；平台不规定“看到某任务
就先调用某工具/技能”的固定序列。

- Capability Pack 激活、停用和恢复继续由 Run observation 作为 durable 意图；
- Skill 激活、停用只产生 methodology guidance，不改变工具权限、scope、审批或终态权威；
- 动态激活不重写稳定 system/task/profile prefix，不污染 append-only history；
- 新出现的未知缺口必须显式返回 gap/closest 信息，不能伪装成“没有能力”或自动静默降级为猜词。

## 2. Capability Catalog

`capability.search` 扩展为小型语义目录入口，而不是 workflow：

- `operation=search`：按 query 匹配 installed/allowed Pack；`activate=false` 仅看候选，
  `activate=true` 可兼容地激活首个匹配 Pack；
- `operation=activate` + `pack_id`：显式激活指定 Pack 及其依赖闭包；
- `operation=deactivate` + `pack_id`：释放不再需要的根 Pack；被其他 active Pack 依赖时拒绝；
- 未匹配时 payload 明确给出 `unknown_capability_gap`、query 与 catalog Pack 数量；
- 激活/停用结果写入 observation 的 `activated_packs/deactivated_packs`，恢复时按事件顺序回放，
  因此 pause/resume/restart 后仍保持粘性；
- ToolRuntime 在 `capability.search` 结果上附带已激活 Pack 与不可用能力的 Provider preflight
  摘要；下一轮 ContextBuilder 继续投影不可用原因，不把 unavailable 能力放入可调用 schema。

## 3. Skill Catalog

Skill 是方法论资产，不是权限或 workflow 分支。Runtime 核心定义 resident `skill.search`；控制面
`RuntimeV3SkillRegistryAdapter` 提供 handler，portable 核心无 registry 时该能力保持可见但
preflight 为不可用，不引入 control-plane 依赖。

### 3.1 搜索与激活

- `operation=search` 只返回轻量 metadata：skill id/version/title/summary/domains/triggers/
  score/match reasons；不读取或返回 methodology body；
- 无匹配时返回 `unknown_skill_gap` 与 SkillRegistry 的 `closest` 候选名称，帮助模型改写查询；
- `operation=activate` 按 `skill_id` 与可选 `version` 加载已批准、版本匹配、未超长度上限的
  SkillManifest，并把 bounded manifest 写入 observation payload；
- `operation=deactivate` 只移除本 Run 的动态激活记录，不修改全局 Skill registry；
- Role/Preset 基线 skills 不可被目录 payload 删除；只允许扩展/回收 Run 行为级 additional skills。

### 3.2 Durable 投影与缓存

- `ContextBuilder` 只接受 `source_capability=skill.search`、`status=ok` 的 observation 作为
  激活证据，按 observation 顺序应用 manifest 激活与 deactivate；
- 动态 Skill 投影到 `ModelVisibleContext.dynamic_skills`，不进入 `skills` 基线字段；
- `stable_prefix_sha256`、PromptComposer `prompt_bundle_hash` 与 system payload 的 baseline
  `skills` 保持不变；`ProviderNativeModelCall` 把动态方法论放在 current-state 的
  `additional_skills` 尾部；
- resume/restart 直接从事件观察重建同一动态 Skill 集，不依赖内存字典或模型摘要；
- 恶意目标输出即使伪造 `activated_skill_manifests` 字段，也因 source capability 不匹配被忽略。

## 4. 验收矩阵

| 场景 | 必须证明 |
| --- | --- |
| Capability 显式搜索 | `activate=false` 不改 active packs；结果含 Pack/能力摘要 |
| Capability 激活/停用 | 显式 pack_id 激活依赖闭包；停用后 specialist 能力消失，resident base 保留 |
| Capability 粘性 | 激活/停用 observation 按顺序恢复；重启不依赖进程内存 |
| Capability 未知 gap | 无匹配时显式 `unknown_capability_gap`；catalog 计数正确 |
| Provider preflight | 激活后立即返回不可用原因，下一轮不进入 active/callable tool schema |
| Skill 搜索 | 搜索只返回元数据，不泄露/加载 body；未知查询返回 closest 候选 |
| Skill 激活/停用 | manifest 验证 approved/version/size；激活粘性、停用可恢复 |
| Cache 稳定 | 动态 Skill 不改变 system、stable prefix hash、prompt bundle hash 或历史 |
| Trust 隔离 | 只有 `skill.search` 可携带动态 Skill activation；基线角色 Skill 不可移除 |

## 5. 模块归属

- `capability_packs.py`：Capability catalog 操作、Pack 激活/停用、未知 gap、observation 恢复；
- `tool_runtime.py`：Capability search 的 Provider preflight 摘要注入；
- `domain_packs.py`：向生产 registry 注入可选 `skill.search` handler；
- `runtime_v3_skill_registry.py`：Skill metadata 搜索、closest gap、manifest 激活与目录 handler；
- `context.py` / `model_runtime.py`：动态 Skill 的 durable 重建与动态尾部投影；
- `runtime_v3_execution.py`：Manager 组装时接入 Skill registry handler。
