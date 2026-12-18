# R0 设计决策清单（操作员评审）

状态：D-01 至 D-08 已由操作员评审确认（2026-12-18，含下文的修订）；
D-09 长任务持久化连续性方案和 D-10 Preset/Role 目录自评待最终确认。R0 仍未冻结，不得进入 H-M1/H-M2 实现。

Authority: [`最终改进方案.md`](../../最终改进方案.md)、
[`product-blueprint.md`](product-blueprint.md)、
[`agent-harness-blueprint.md`](agent-harness-blueprint.md)

每条决策都给出推荐默认值、备选和影响。操作员可以逐条确认、修改或要求先做原型/评估。

## D-01 Preset 正式目录和竞赛入口

**问题：** 首批系统 Preset 怎样划分？竞赛是否需要一个独立 Preset？

**推荐：** 首批配置族为 `main / general / real_world / assessment / ctf / benchmark`。

- Agent Chat 根入口固定从 `main` 开始；
- Professional Mode 可选择 `real_world / assessment / general / ctf / benchmark` 等起始 Preset，并可指定 Role；
- headless 竞赛默认由 `main` 调度，消费 competition/CTF/benchmark Adapter 的题目、附件和官方
  Evaluator 契约；Adapter/项目配置可以在白名单内选择不同的起始 Preset；
- 不单独增加写死的 `competition` Kernel 分支。如果运营上需要 `competition` Preset，可作为
  Adapter/Policy 组合的配置预设，而不是新执行引擎。

**操作员结论（2026-12-18）：已确认并修订。**

- 增加 `real_world` Preset，用于真实授权环境和长期持续任务；
- `assessment` 保留为有界/受控评估 Preset，与 `real_world` 区分；
- `competition` 不单独增加；竞赛通过 `main`（或策略允许的起始 Preset）+ Competition/Evaluator
  Adapter 组合；
- 真实环境/竞赛/靶场的长任务怎样持久化、不中断和恢复，纳入 D-09。

**需要确认：** 上述初始家族是否足够？是否希望 Professional Mode 直接列出
`competition` 作为独立选项？已有结论：见上方操作员结论。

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

**操作员结论（2026-12-18）：已确认。** 子实例可带可选 Preset，但受父 Preset/平台/项目/Run 白名单与预算约束。

## D-03 并行 Agent 与同目标副作用策略

**问题：** 一个 Run 是否允许并行启动多个 AgentInstance？

**推荐：**

- 允许并行分析只读/独立子问题，由父实例和预算策略决定；
- 同目标的写操作、审批绑定、清理和 readback 由平台串行化/加锁，不能靠 Agent 自觉；
- 子实例的结果独立返回；共享项目证据由平台合并，同一目标冲突进入待协调状态；
- 取消/超时从父级向下传播；已完成子实例保持其真实历史状态。

**需要确认：** 并行默认是否需要 Preset 显式开启，还是所有 Preset 在预算内默认可并行？
推荐：`main/benchmark/ctf` 默认可并行只读子任务，写操作始终受 mutation lock。

**操作员结论（2026-12-18）：已确认。** 允许并行只读分析；同目标写操作、审批、清理和 readback 由平台强制串行/加锁/幂等。

## D-04 模型路由与全局模型配置边界

**问题：** Preset、Role、AgentInstance 怎样决定模型？是否允许每个 Preset 一套模型？

**推荐：**

- Provider/key/base URL/健康路由仍由全局 ModelConfig 控制；
- `main_agent / evidence_judge / objective_verifier` 和领域 Role 使用现有全局角色模型配置；
- Preset 可声明所需的模型角色或能力画像，但不直接保存密钥，不随意复制模型配置；
- 每个 AgentInstance 创建时冻结最终解析出的 model/provider/route，保证回放和成本可追溯；
- 不在产品配置里开放 Pro 模型默认或按任务硬编码特殊模型。

**需要确认：** 是否同意“模型配置按角色由全局控制，Preset 只能引用模型角色/能力画像”？

**操作员结论（2026-12-18）：已确认并修订。**

- 默认仍使用全局角色模型配置和相同默认模型；
- 派遣/委派时允许由派遣者指定本次 AgentInstance 的思考强度（reasoning effort）和预算/额度，
  但必须在全局/项目/平台上限内；
- 最终解析出的模型、思考强度、token/cost/时间/步骤额度在实例创建时冻结并可审计；
- 不允许 Preset/Role 直接持有密钥、绕过全局模型配置或静默切换 Provider/模型。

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

**操作员结论（2026-12-18）：已确认。**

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

**操作员结论（2026-12-18）：已确认。**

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

**操作员结论（2026-12-18）：已确认并补充。**

- 常驻基础工具不通过 Preset/Role 隐藏；
- 在完全放开/开放授权模式下，环境支持且位于授权 scope/RoE 内的基础工具不应再因额外通用策略被拒绝；
- 平台硬边界（授权范围、RoE、秘密隔离、副作用清理/readback、官方 Evaluator 权威、环境不可用）
  仍必须生效，不能用“完全放开”绕过。

## D-08 项目默认资源策略与 Prompt/Description 定制边界

**问题：** 新项目默认启用哪些全局 MCP/Skills/Knowledge/Packs？用户能否自由编辑提示词？

**推荐：**

- 新项目初始必须带一组可用的**基础支撑能力画像**：resident base tools + built-in safe packs/Skills
  + 与项目类型匹配的基础资源/连接器，使项目创建后即可支撑真实任务，而不是默认全部关闭、空手开始；
- 高风险外部资源、未知/实验性 MCP、外部知识源和需要额外外部副作用的 Pack 需要项目显式启用或
  用户确认；项目只能管理全局目录的启用子集；
- Preset/Role/Skill/Tool 描述由系统版本化 registry 管理，普通界面不暴露原始系统提示词编辑；
  未来若开放自定义，必须作为版本化、不可越权的项目/团队配置，不得覆盖平台不变量；
- UI 操作员可见本地化说明，模型可见语义合同分开发布，同一来源、不同受众。

**需要确认：** 是否同意“新项目 fail-closed + 统计/审计后启用外部资源”，以及首版不允许普通用户
直接编辑系统 Prompt？

**操作员结论（2026-12-18）：已确认并修订。**

- 首版不开放普通用户直接编辑系统 Prompt；
- 新项目不是全部 fail-closed：初始化时应有基础支撑能力（base tools + 默认安全 packs/Skills +
  与任务类型匹配的基础资源），保证创建即可工作；
- 对外部/高风险/实验性资源仍采用显式启用或确认，项目只能从全局目录选择启用子集；
- 基础支撑能力的精确目录由项目/能力模块设计确定，但必须满足“开箱可用、风险可控、可审计”。

## D-09 长任务持久化、连续运行和恢复语义

**问题：** `real_world` 真实环境任务、竞赛/靶场 headless 任务可能持续很长时间，系统怎样保证
任务持久化、不中断、不丢失进度、不在重启后重复危险动作？

**推荐方案：**

1. **Long-running Campaign（长任务会话/活动）+ Durable Run（可恢复执行）分离。**
   - WorkSession 可以是一个长期持续的 Campaign：绑定项目、目标、策略、启用资源、时间窗、
     总预算、调度/触发方式和关联的 Run 列表；
   - 一个 Run 仍是一次有边界、可 checkpoint、可恢复、可终态的执行；不能做成没有压缩、
     没有预算上限的无限上下文 Run；
   - 连续运行由 Campaign 驱动：Run 结束/暂停/失败后可依据策略在同一 Project/WorkSession 下
     发起下一次 Run、继续未完成的覆盖或等待下一次触发，并复用项目资产/证据/记忆（受 D-05 约束）；
   - 单次真实任务若耗时很长，允许长 wall-time 的 Run，但其状态必须持续 checkpoint、受 lease/预算/
     取消和时间窗控制，并可由 Campaign 接续。

2. **持久化与恢复机制。**
   - 事件、步骤、action/observation、evidence/artifact、审批、Evaluator 状态和预算在确认执行/回执前
     持久化，使用 append-only truth + event cursor/checkpoint；
   - supervisor/recovery 根据 lease + heartbeat 接管失联 owner；接管后从最后 checkpoint 恢复；
   - 幂等键与 pending action 持久化，普通步骤不重复执行；有副作用动作若结果未知，必须先
     readback/补偿/清理判定，再决定是否重试；
   - provider/网络/evaluator pending/等待审批（如策略要求）属于持久化等待状态，带退避/重试计划和
     原因，不误判为终态失败；
   - 原进程、容器或外部 provider 崩溃时，能在新进程/新节点恢复；恢复不重放已完成副作用；
   - `real_world` Campaign 可按策略自动续跑；竞赛/靶场按 Competition/ChallengeSession 的 wall-time、
     取消、隔离、恢复和官方规则续跑/结束。

3. **“不中断”的准确承诺。**
   - 平台不能承诺外部进程/网络永不失败，但承诺：状态不丢、进度可恢复、危险动作不盲目重放、
     外部等待不被误判、在不违反规则/授权/预算时自动恢复或续跑；若不能继续，必须显示真实
     `waiting/paused/partial/failed` 原因，绝不伪造成功或静默丢弃。

4. **与记忆和竞赛边界的关系。**
   - Project/WorkSession 连续性使用项目事实与有来源的会话记忆；竞赛默认关闭跨 Run 记忆；
   - headless 竞赛不依赖 UI；Campaign 调度和 evaluator 事实都必须持久化并可由新进程接管；
   - 审批策略在 headless 竞赛中由 Manifest/Adapter 预授权（D-06），`real_world` 保持项目 RoE/审批规则。

**需要操作员确认：** 接受“长期 Campaign + 有界可恢复 Run（而非无限 Run）”的连续性模型吗？

## D-10 Preset/Role 目录自评

**问题：** 当前 Preset 和 Role 的边界是否足够清晰，哪些应该拆分或重命名？

**设计建议：**

- Preset：保留 `main / general / real_world / assessment / ctf / benchmark`。其中 `real_world`
  强调长期 Campaign/真实环境运行，`assessment` 强调有界受控评估；如果后续发现两者提示词
  重叠，可将 `assessment` 收敛回 `general + 评估交付模板`。不增加 `competition` Preset。
- Role 建议：
  - 拆分 `reconnaissance_and_osint_analyst` → `reconnaissance_analyst` + `osint_analyst`；
  - 拆分 `vulnerability_discovery_and_repair_analyst` → `vulnerability_research_analyst` +
    `repair_engineer`；
  - 拆分 `cloud_and_adversarial_security_analyst` → `cloud_security_analyst` +
    `adversarial_security_analyst`；
  - 重命名 `binary_and_exploitation_analyst` → `binary_and_pwn_analyst`，避免与
    `exploitation_analyst` 混淆；
  - 暂时保留 `host_and_directory_security_analyst`；当 AD 深度能力成为独立 holdout 后再拆分；
  - 保留 `ctf_solver` 与 `evaluated_challenge_solver` 的区分（flag/答案 vs 官方 Evaluator）。
- Preset 只携带通用工作方式/约束/上下文/记忆/委派策略和通用 Skill 基线；专业 packs/Skills/
  领域方法放到 Role + Skill，避免 Preset 与 Role 提示词重复或冲突。

**需要操作员确认：** 是否同意上述 Role 拆分/重命名方案，或希望先保留当前 16 个 Role 作为
R0/R1 初始目录、在能力深度测试后再拆？

## R0 退出条件

R0 完成需要：

1. D-01 至 D-08 已记录结论（含操作员修订）；D-09 长任务连续性模型与 D-10 Preset/Role 目录自评获得确认；
2. `product-blueprint.md`、`agent-harness-blueprint.md`、`capability-result-test-matrix.md`
   与 Runtime V3 contracts 完成交叉审计；
3. R0 更新产品蓝图、Harness 蓝图与能力矩阵的状态，不开始业务代码；
4. 操作员确认整体方向、预算和优先级，然后进入 H-M1/H-M2 详细设计与 R1 实现。
