# H-M1 配置、注册表与 Deterministic Prompt Composer 详细设计

状态：H1.1–H1.3 已按本设计实现并通过 Registry、Role 迁移、Coverage Matrix、
Prompt Composer 与 Runtime V3 回归测试（2026-12-18）；后续变更必须保持本文件合同与
[`r0-implementation-roadmap.md`](r0-implementation-roadmap.md) 中的验收要求。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)、
[`r0-design-decisions.md`](r0-design-decisions.md)

## 1. 目标与非目标

H-M1 把“Preset 怎样工作、Role 解决什么问题、目标上下文、连续性、技能与工具目录”
变成可版本化、可哈希、可校验、可渐进披露的数据；Kernel 和前端业务逻辑不因新增
领域或基准而分支。

非目标：

- 不在 Preset/Role 中写固定工具序列、阶段图、Benchmark URL、payload 或 flag 正则；
- 不让 Preset/Role 保存 provider secret 或覆盖平台 scope/RoE/终态不变量；
- 不在 H-M1 实现多 Agent 共享事件流、并发锁或 Sustained Operation 调度（属 H-M2/H2.3+H-M4/H-M5）；
- 不把“存在配置/能力包”当作真实能力成熟；真实 provider 与 holdout 仍由 R4 验收。

## 2. 权威数据源

| 数据 | 唯一来源 | 说明 |
| --- | --- | --- |
| Preset | `configs/runtime-v3/presets.yaml` | 起始工作/协调姿态、通用纪律和预算上限 |
| Domain Role + Skill + Pack 映射 | `configs/runtime-v3/domain-agents.yaml` | 19 个领域 Role；SkillManifest 与 profile 同源加载 |
| Capability Pack / Tool | 现有 `build_domain_pack_registry()` 与 pack manifest | 真实 capability descriptor、provider chain、结果 schema；不复制工具清单 |
| Prompt/Description | 由 Preset、Role、Skill、Capability 的规范化元数据派生 | 统一进入 `PromptDescriptionRegistry`；不维护第二份手写目录 |
| 模型角色绑定 | 全局 `ModelConfig`，由 `runtime_v3_model_roles.py` 派生角色名 | Preset/Role 不保存密钥或 provider route |

## 3. 合同与 Schema

### 3.1 正交维度

- `TargetContext = lab | live | competition`
- `ContinuityMode = single_run | sustained`
- `ExecutionPresetSpec`：`preset_id / version / title / summary / guidance /
  allowed_roles / allowed_target_contexts / allowed_continuity_modes /
  default_skill_refs / tool_policy / context_policy / memory_policy /
  delegation_policy / metadata`。
- `AgentProfileSpec` 继续作为单个 AgentInstance 的**冻结解析结果**，增加
  `preset_id / preset_version / target_context / continuity_mode /
  registry_version`。
- `PromptDescriptionRecord`：`record_id / version / scope / audience /
  locale / summary / body / source_ref / compatibility / metadata`，带
  deterministic `record_hash`。

所有模型拒绝 workflow/tool-sequence 元数据键；未知字段 fail closed。

### 3.2 版本和哈希

- `ExecutionPresetSpec.preset_hash`、`SkillManifest.manifest_hash`、
  `AgentProfileSpec.profile_hash`、`PromptDescriptionRecord.record_hash`
  均使用规范化 JSON（sort keys、固定 separator）计算 SHA-256；
- `RuntimeV3HarnessRegistry.registry_hash` 覆盖 Preset、Role alias 与规范化
  Role/Skill 引用；变更任一配置都会改变 hash；
- Run 创建时冻结 EffectiveAgentProfile 和 registry hash，恢复时不得按最新配置重算。

## 4. 解析与合并规则

`RuntimeV3HarnessRegistry.resolve_effective_profile(...)` 必须是确定性函数：

1. 解析 Preset；未显式指定时，直接 RuntimeV3 任务默认 `general`，Agent Chat/竞赛根
   由调用方显式传 `main`；
2. 解析 Role/Profile ID；旧名称先按 `role_aliases` + `task_type` 规范化；拆分后的旧
   合并角色缺少 task_type 时必须报错，不做猜测；
3. 校验 Role 是否支持 `task_type`，`target_context`/`continuity_mode` 是否被 Preset 允许；
   `target_context=competition` 必须同时有已注册 Adapter；
4. 合并指导文本：平台不变量永远优先，其次 Preset，再 Role；Preset 与 Role 只写自身职责，
   不相互复制；
5. 合并 Skills：Preset 默认 Skills 与 Role Skills 按 `(skill_id, version)` 去重并保持稳定顺序；
6. 合并策略只允许收窄：
   - `tool_policy`：全部 `allow_all` 时可合并；任一策略限制且无法用当前表示精确表达交集时
     报错，不能静默放宽；
   - `context_policy`：数值限制取更小值；
   - `memory_policy`：读写权限取更严格等级，记录数取更小值；
   - `delegation_policy`：必须 Preset 与 Role 都允许；角色白名单取交集（空列表不额外扩权），
     Preset 白名单参与校验；深度/次数/步数取更小值；
7. 输出冻结的 `EffectiveAgentProfile`（`AgentProfileSpec`）和对应 Skill manifests，
   写入 `preset_id`、`target_context`、`continuity_mode`、`registry_version` 与 hash。

## 5. Preset 目录

| Preset | 用途 | 关键约束 |
| --- | --- | --- |
| `main` | 根组织者；Agent Chat、竞赛 headless 默认入口 | 可调度白名单内的专业 Role；不固定阶段或工具顺序 |
| `general` | 直接执行通用安全/探索任务 | 保留常驻基础工具；按目标与 Role 自行选择机制 |
| `assessment` | 广义评估、资产/供应链/云资产/OSINT 收集、审计与报告 | 不绑定 single_run 或 lab；可与 live/sustained 正交组合 |
| `ctf` | flag/答案/挑战交付 | 消费官方反馈；不内置题目或提交细则 |
| `benchmark` | 官方 Evaluator/Oracle/Submission 交付 | 由 Adapter 决定提交契约与官方权威；Preset 不包含 URL/schema |

`competition` 不是 Preset；`TargetContext=competition` 必须与 Preset 和
Competition/Evaluator Adapter 组合。

## 6. Role 目录、迁移与 Coverage

H1.2 的 canonical 目录为蓝图定义的 19 个领域 Role；`main_agent` 是唯一可被
AgentInstance 使用的核心 Agent Role（`evidence_judge`、`objective_verifier` 保持
Judge/Verifier 服务角色，不因“模型角色”而自动成为委派目标）。

迁移规则采用声明式 `role_aliases`：

- 重命名：`binary_and_exploitation_analyst -> binary_and_pwn_analyst`；
- 拆分并按 `task_type` 消除歧义：
  `reconnaissance_and_osint_analyst -> reconnaissance_analyst | osint_analyst`；
  `vulnerability_discovery_and_repair_analyst -> vulnerability_research_analyst | repair_engineer`；
  `cloud_and_adversarial_security_analyst -> cloud_security_analyst | adversarial_security_analyst`；
- 旧 `profile_id` 同样通过别名解析；持久化模型覆盖在迁移时复制到所有 replacement Role，
  已存在的 canonical 覆盖不被覆盖。

Coverage Matrix 由 Role 配置中的 `pack_id + supporting_pack_ids`、实际已安装 pack
和 pack capability 计算。门禁要求：

- 每个已安装 pack 至少被一个 Role 覆盖，否则视为 orphan pack；
- 每个 Role 的 pack 引用必须已安装，禁止悬空引用；
- 每个 Role 至少有一个已注册 Skill，禁止只有角色名没有方法指导；
- 测试输出 Role -> Pack -> Capability 的可重建映射；新增 pack 必须补映射或明确标为实验性。

## 7. Prompt/Description Registry 与 Composer

`PromptDescriptionRegistry` 把平台不变量、Preset guidance、Role mission、Skill、
Tool/Capability 描述和 Adapter 描述统一成 `PromptDescriptionRecord`；模型可见与
操作员可见使用相同来源，但按 `audience` 分离投影。

Composer 的稳定顺序固定为：

```text
platform invariants
  -> preset guidance
  -> role mission
  -> project/run/scope contract
  -> active skills
  -> active tool descriptions (sorted by stable id)
  -> adapter/delivery contract
```

约束：

- 同一输入重复 compose 必须产生完全相同的 section hash 与 bundle hash；
- 同一 section id 出现不同内容时 fail closed（冲突），不能静默覆盖；
- tool 排序按 capability_id 稳定排序，新增/停用工具必须显式记录导致的前缀 hash 变化；
- 不在 Prompt 中注入 obligation/debt/settlement/repair 内部 schema，不写死 DVWA/CVE/
  Benchmark 名或固定 URL/payload；
- 稳态 context 的前缀 hash 与 `prompt_bundle_hash` 进入模型上下文诊断和缓存验收；
  `cache >=90%` 仍是 F/G5 门禁，不能在 H1 通过降低标准绕过。

## 8. 错误语义与失败处理

- 未知 Preset/Role/Profile/Pack/Skill：明确 `ValueError`，服务层转成可读配置错误；
- 旧拆分 Role 缺 task_type：明确要求调用方指定 task_type，禁止猜测；
- Preset 不允许的 target_context/continuity_mode：拒绝启动，不能静默改写；
- `competition` 无 Adapter：拒绝启动并说明缺少 official evaluator/submission adapter；
- 不可表示的策略交集：fail closed，不静默放宽权限；
- provider/能力不可用由现有 preflight 产生模型可见 observation，不伪装成配置失败或成功。

## 9. H1.1–H1.3 验收

### H1.1

- Preset/TargetContext/ContinuityMode/Role/Skill/Tool/Prompt/Description 模型可验证；
- 非法组合、未知引用、workflow metadata、版本/hash 稳定性均有单测；
- 只读加载默认配置不依赖 model provider、网络或 live 目标。

### H1.2

- 19 个领域 Role 与 3 个核心模型角色的职责边界测试；
- 旧角色/旧 profile alias 的 rename 与 split 迁移测试；
- Role-Capability Coverage Matrix 全量 pack 覆盖测试，无 orphan pack/悬空 pack；
- 模型角色设置目录继续从 canonical 配置派生，不恢复旧 V2 8 角色流水线。

### H1.3

- Composer 顺序、稳定 hash、冲突拒绝、audience 分离与工具变更 hash 测试；
- RuntimeV3ContextBuilder 产出 `prompt_bundle_hash` 且跨步骤稳定，业务能力变化时可见变化；
- 反漂移 guard 确认无 benchmark/target 名称与固定工具序列。
