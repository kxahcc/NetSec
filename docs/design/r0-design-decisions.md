# R0 设计决策清单（操作员评审）

状态：打开（2026-12-18）。这些决策不阻塞继续整理设计材料，但在本文件标记
“已确认”之前不得冻结 R0 或进入 H-M1/H-M2 实现。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)

每条决策都给出推荐默认值、备选和影响。操作员可以逐条确认、修改或要求先做原型/评估。

## D-01 Preset 正式目录和竞赛入口

**问题：** 首批系统 Preset 怎样划分？竞赛是否需要一个独立 Preset？

**推荐：** 首批配置族为 `main / general / assessment / ctf / benchmark`。

- Agent Chat 根入口固定从 `main` 开始；
- Professional Mode 可选择 `assessment / general / ctf / benchmark` 等起始 Preset，并可指定 Role；
- headless 竞赛默认由 `main` 调度，消费 competition/CTF/benchmark Adapter 的题目、附件和官方
  Evaluator 契约；Adapter/项目配置可以在白名单内选择不同的起始 Preset；
- 不单独增加写死的 `competition` Kernel 分支。如果运营上需要 `competition` Preset，可作为
  Adapter/Policy 组合的配置预设，而不是新执行引擎。

**需要确认：** 上述五个初始家族是否足够？是否希望 Professional Mode 直接列出
`competition` 作为独立选项？

## D-02 子 Agent 的 Preset 选择与委派边界

**问题：** 父 Agent 委派子 Agent 时，是否允许为子 Agent 选择不同的 Preset？允许任意选吗？

**推荐：** `DelegationRequest` 必须指定 `role`，可选 `preset_id`。规则：

- 未指定 Preset 时继承父实例所在的委派默认或由 Role 的默认 Preset 解析；
- 指定 Preset 时必须在父 Preset 的 `allowed_delegation_presets`、平台全局白名单和 RunContract 内；
- 子实例的 scope 只能收窄，资源/pack/skills 是项目启用子集与 Run 资源的交集；
- 子实例可以继续委派后代，但受深度/数量/预算/角色和 Preset 白名单限制；
- 子实例不能把自己提升为更宽权限或修改项目资源策略。

**需要确认：** 是否接受“委派可带可选 Preset，但必须在策略白名单内”？还是希望子实例
只能继承父 Preset（除 Professional Mode 的起始选择外）？

## D-03 并行 Agent 与同目标副作用策略

**问题：** 一个 Run 是否允许并行启动多个 AgentInstance？

**推荐：**

- 允许并行分析只读/独立子问题，由父实例和预算策略决定；
- 同目标的写操作、审批绑定、清理和 readback 由平台串行化/加锁，不能靠 Agent 自觉；
- 子实例的结果独立返回；共享项目证据由平台合并，同一目标冲突进入待协调状态；
- 取消/超时从父级向下传播；已完成子实例保持其真实历史状态。

**需要确认：** 并行默认是否需要 Preset 显式开启，还是所有 Preset 在预算内默认可并行？
推荐：`main/benchmark/ctf` 默认可并行只读子任务，写操作始终受 mutation lock。

## D-04 模型路由与全局模型配置边界

**问题：** Preset、Role、AgentInstance 怎样决定模型？是否允许每个 Preset 一套模型？

**推荐：**

- Provider/key/base URL/健康路由仍由全局 ModelConfig 控制；
- `main_agent / evidence_judge / objective_verifier` 和领域 Role 使用现有全局角色模型配置；
- Preset 可声明所需的模型角色或能力画像，但不直接保存密钥，不随意复制模型配置；
- 每个 AgentInstance 创建时冻结最终解析出的 model/provider/route，保证回放和成本可追溯；
- 不在产品配置里开放 Pro 模型默认或按任务硬编码特殊模型。

**需要确认：** 是否同意“模型配置按角色由全局控制，Preset 只能引用模型角色/能力画像”？

## D-05 分层记忆共享、提升和竞赛关闭范围

**问题：** 多 Agent 之间哪些记忆共享？什么能从子 Agent/目标观测转成项目事实？

**推荐：**

- AgentInstance working memory 默认私有；父只接收结构化回执和证据指针；
- WorkSession memory 限本会话/其 Run，用户可见；Project memory 是项目范围内的共享只读事实；
- 目标/工具输出的未验证文本不能自动成为可信项目记忆；只有平台投影或 Judge/Verifier 确认
  的 evidence/verdict 才能提升为 confirmed project fact；
- 记忆写入带来源、scope、置信度、过期/删除策略；秘密永不进入长期记忆；
- 竞赛/评测 profile 默认关闭跨 Run 记忆，仅保留同一隔离会话内的显式状态。

**需要确认：** 是否接受“子 Agent 私有工作记忆 + 项目级只读事实 + 证据/判定提升”这个边界？

## D-06 Headless 竞赛的自动提交/审批策略

**问题：** Headless 竞赛如何自动提交而不影响安全边界？

**推荐：**

- 只有 Competition/Adapter 明确声明且在任务授权范围内的官方 submission capability 可被调用；
- headless 模式下由 task manifest 预授权官方 submission/observable scope，提交动作审计记录，
  不需要 UI 确认；交互式用户场景保留显式审批策略；
- 官方 Evaluator 的 accepted/pending/rejected/unknown 是唯一最终权威；模型可重试，但不能
  覆盖官方状态；
- 提交内容必须带 opaque submission id、payload hash/redacted summary 和 artifact provenance；
- 禁止把 evaluator 地址混入攻击 target scope 或泄露给普通目标工具。

**需要确认：** 是否同意“竞赛 manifest 预授权官方 submission，普通交互环境仍需确认”的区分？

## D-07 常驻基础工具与策略拒绝语义

**问题：** 基础工具始终可见，还是某些 Preset/项目可以隐藏它们？

**推荐：**

- 平台/环境定义的常驻基础工具（shell/bash、python/QuickJS、文件、artifact.read、HTTP/browser、
  控制动作、capability/skill search）只要环境支持就始终进入工具层；
- Preset/Role 不能通过隐藏工具来假装安全；安全由 scope/RoE/policy/approval/fallback 规则实现；
- ProjectPolicy 或 RunContract 可以 deny 或 approval-gate 某工具/能力的实际执行；模型看到的
  应是明确的 `policy denied/approval required/environment unsupported` 观察；
- 基础工具 schema 在 Run/实例内稳定，避免缓存抖动；只有环境或策略变化才更新激活状态并记录原因。

**需要确认：** 是否接受“基础工具不藏，靠策略限制并显示原因”的原则？

## D-08 项目默认资源策略与 Prompt/Description 定制边界

**问题：** 新项目默认启用哪些全局 MCP/Skills/Knowledge/Packs？用户能否自由编辑提示词？

**推荐：**

- 新项目默认只启用安全基础能力（resident base tools + built-in safe packs/Skills，按当前默认策略）；
- MCP 连接器、外部知识源、实验性 Skills、需要外部副作用的 Pack 默认不自动启用，需要项目显式
  启用或用户确认；项目只能管理全局目录的启用子集；
- Preset/Role/Skill/Tool 描述由系统版本化 registry 管理，普通界面不暴露原始系统提示词编辑；
  未来若开放自定义，必须作为版本化、不可越权的项目/团队配置，不得覆盖平台不变量；
- UI 操作员可见本地化说明，模型可见语义合同分开发布，同一来源、不同受众。

**需要确认：** 是否同意“新项目 fail-closed + 统计/审计后启用外部资源”，以及首版不允许普通用户
直接编辑系统 Prompt？

## R0 退出条件

R0 完成需要：

1. D-01 至 D-08 有明确结论（接受推荐或记录修改）；
2. `product-blueprint.md`、`agent-harness-blueprint.md`、`capability-result-test-matrix.md`
   与 Runtime V3 contracts 完成交叉审计；
3. R0 更新产品蓝图、Harness 蓝图与能力矩阵的状态，不开始业务代码；
4. 操作员确认整体方向、预算和优先级，然后进入 H-M1/H-M2 详细设计与 R1 实现。
