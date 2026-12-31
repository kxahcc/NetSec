# NetSec Agent V3 Harness、Agent 组合与竞赛执行蓝图

状态：**当前有效设计**。实现状态、提交与验收证据只记录在路线图和审计账本。

本文件把产品目标翻译成 Harness 机制：模型怎样组织、怎样调度多个 Agent、
怎样看工具与 Skills、怎样组织上下文和记忆、怎样保持缓存与隔离，以及怎样用同一套
Runtime 自动完成专业竞赛/headless 任务。它是 R1 实现的设计输入，不代表已经实现。

## 1. 目标与边界

### 1.1 目标

- 同一套 Kernel、ToolRuntime、EvidenceLedger、Judge/Verifier/Evaluator 和
  ExecutionEnvironment 支撑 Agent 对话、专业模式、项目任务与竞赛 headless；
- 模型负责理解、规划、探索、工具选择和语义结论；平台负责 scope、RoE、工具执行、
  证据身份、副作用、清理、验证和终态；
- 一个 Run 内可以由多个 AgentInstance 组成动态执行组织，不把角色和阶段写死成 workflow；
- 基础工具常驻，专业工具、Skills、知识、记忆按需渐进披露和召回；
- 组织者上下文保持干净，专业 Agent 专注自己的目标并返回带证据的结构化结果；
- 上下文前缀、工具 schema 与历史追加方式支持高缓存复用和可恢复执行；
- 新领域、新工具、新 MCP、新靶场或新竞赛只增加数据/能力/适配器，不改 Kernel 或页面业务分支。

### 1.2 非目标

- 不把某个成熟 Agent 产品的实现或框架原样搬进本系统。
- 不做自定义命令 DSL、逐命令解析器或平台私有 action JSON。
- 不做固定阶段图（先 ASM 再 Host、先识题再某固定工具序列）作为通用执行流程；
  阶段只能在单个 Adapter/Skill 明确需要时作为能力数据存在。
- 不让 Preset/Role 通过提示词扩大 project scope、替换 Judge/Evaluator 或覆盖平台不变量。
- 不把复杂展示当作能力成熟。所有展示最终必须有真实能力结果和测试链。

## 2. 核心对象与职责

| 对象 | 职责 | 权威归属 |
| --- | --- | --- |
| Run | 一次持久执行、证据、验证、清理和终态单元 | Runtime V3 event store |
| AgentInstance | Run 内一个实际工作的 Agent：根或子实例，拥有自己的 Preset、Role、目标、上下文、记忆、工具、预算和返回结果 | Harness/runtime provenance，统一写入同一 Run 事件流 |
| ExecutionPreset | “怎样工作”的可复用配置：通用纪律、基础工具使用规范、默认 Skills、上下文/记忆/委派策略和入口分类 | 全局配置目录（版本化） |
| TargetContext | 任务所处目标语境：`lab` / `live` / `competition` | RunContract/Project/Adapter 数据，不是 Preset |
| ContinuityMode | 任务时间连续性：`single_run` / `sustained`（持续作业） | Sustained Operation WorkSession 配置，不是 Preset |
| Role | “解决哪类专业问题”的专业身份：domain、任务类型、领域方法论、推荐能力包/Skills、重点证据 | Role registry（版本化） |
| EffectiveAgentProfile | Preset、Role、ProjectPolicy、RunContract、Environment 解析后的单个 AgentInstance 冻结配置 | Run/AgentInstance provenance |
| DeliveryContract | 任务交付与验收契约（报告、flag、官方 Evaluator、trace、repair 等），只来自真实 adapter/outcome/evaluator | Run/TaskSpec 与 Adapter registry |
| BaseTools | 环境支持时常驻的基础工具与语义控制动作 | Platform/ExecutionEnvironment |
| CapabilityPack | 领域专业能力与 provider 链；按需搜索/激活 | Capability registry + pack manifest |
| Skill | 可复用专业方法与参考资料，渐进加载，不是固定 workflow | Skill registry |
| Knowledge | 全局知识来源/检索引用 | Knowledge service |
| Memory | AgentInstance、WorkSession、Project 等不同作用域的经过验证的事实/摘要 | Memory port（不可替代证据真本） |

### 2.1 Run 与 AgentInstance 的关系

```text
Run（唯一执行/证据/终态单元）
  └─ Root AgentInstance（Run 创建时冻结初始绑定）
       ├─ Child AgentInstance #1（Role/Preset/预算/上下文独立）
       ├─ Child AgentInstance #2
       │    └─ Grandchild AgentInstance（如果策略允许）
       └─ ...
```

一个 Run 可以只有一个 AgentInstance，也可以调度多个角色配置。AgentInstance：

- 有稳定 `agent_instance_id`、`parent_agent_instance_id`、depth 和创建原因；
- 冻结 `preset_id/version`、`role_id/version`、`EffectiveAgentProfile` 哈希、
  scope/resource 子集、预算和交付/返回格式；
- 拥有隔离的上下文、工具状态、Skills、工作记忆和事件视图；
- 共享 Run 证据账本、project scope、审批平台、清理平台和终态权威；
- 不能直接宣布任务成功、不能绕过 scope、不能让另一个 Agent 的原始输出污染自己的上下文。

AgentInstance 不是第二个 Run，也不是独立真相源。若需要独立的交付契约、终态或重启
生命周期，必须显式创建子 Run 并记录 parent provenance，不能隐式把 AgentInstance 当 Run。

## 3. Preset × Role 组合模型

### 3.1 层次职责

| 层 | 负责 | 不负责 |
| --- | --- | --- |
| Platform invariants | 安全、授权、证据身份、副作用、清理、验证权威、终态、秘密隔离 | 专业方法论、工具选择 |
| RunContract / Adapter | 本次目标、scope、交付/验收方式、官方 evaluator、环境与预算边界 | 通用提示词风格、跨任务 workflow |
| ProjectPolicy | 项目允许使用的 MCP/Skills/Knowledge/packs/environments 与授权范围 | 具体任务路径 |
| ExecutionPreset | 通用工作方式、默认工具使用纪律、上下文/记忆/委派策略、入口组织方式 | 专业领域唯一结论、benchmark 固定 URL/payload |
| Role | 专业领域、方法论、推荐能力包、重点证据、可委派角色 | 覆盖安全策略、扩大项目资源 |
| Skill | 具体方法、检查清单、脚本/参考资源，按需加载 | 改变 Kernel、终止规则或强制固定流程 |
| AgentInstance | 本次 Preset×Role 解析后的实际实例、目标、上下文和预算 | 共享真相的最终判定 |

### 3.2 Preset、TargetContext 与 ContinuityMode 的正交模型

Preset 是配置，不是代码分支；但目标环境与持续时间不属于 Preset 枚举，而是两个正交维度：

**Preset（起始工作/协调姿态）**

- `main`：根组织者，用于 Agent 对话与竞赛/headless 默认启动；重视项目状态、工作板、
  结构化委派和结果综合；
- `general`：直接完成通用安全/探索任务的工作者，保留完整基础工具，适合被委派为通用执行实例；
- `assessment`：广义评估/收集/探索任务族，覆盖资产探测收集、供应链搜集探索、云资产探索、
  OSINT/开源情报、Web/API/Host 评估、审计和报告等；它不是“有界一次性”或“lab 专用”；
- `ctf`：面向 CTF/flag/答案类问题的求解组织方式，接收官方验证反馈，可调度专业 Role；
- `benchmark`：面向官方 Evaluator/Oracle/Submission 契约的交付组织方式；不包含任何具体
  Benchmark URL、payload schema 或固定工具序列。

**TargetContext（目标场景）**

- `lab`：受控靶场/训练环境；
- `live`：实网环境，指真实授权业务/生产/云环境（不是靶场，也不是竞赛题）；决定更严格的
  change/RoE/影响/清理与会话上下文，不表示“长期运行”；
- `competition`：竞赛/评测上下文，由 Competition/Evaluator Adapter 声明官方规则和目标边界。

**ContinuityMode（时间连续性）**

- `single_run`：单次有界执行（默认）；
- `sustained`：持续作业（D-09），通过持久 Sustained Operation/WorkSession + 多个有界可恢复 Run
  承载；可与 `assessment + live`、`assessment + lab` 或竞赛等组合。

**Delivery/VerificationContract（交付与验证）** 由 Adapter/Outcome/Evaluator 目录决定：
报告/证据、flag/答案、官方 Evaluator/Oracle、lab trace、repair patch/tests 等；不独立成为项目模式。

`competition` 不单独增加 Preset；竞赛由 Preset（`main/ctf/benchmark` 等）+ `TargetContext=competition` +
Competition/Evaluator Adapter 组合。Professional Mode 可把常用组合显示为模板，例如
“实网评估 Live Assessment” = `assessment + live`，但不把它们压回单一 Preset 枚举。

### 3.3 解析与合并规则

`resolve(preset, role, target_context, continuity_mode, project_policy, run_contract, environment)`
必须确定性、可哈希：

1. 平台安全、授权、证据和终态不变量不可被覆盖；
2. scope、资源、工具可用性取平台/项目/运行/环境的交集，只能收窄，不能扩权；
3. DeliveryContract、Adapter、Evaluator 与官方验收权只由 RunContract/Adapter 决定；
4. 通用执行纪律、上下文/记忆预算和委派上限由 Preset 与平台上限决定；
5. 领域方法、推荐 packs/Skills 和委派角色偏好由 Role 提供，但不能突破平台/项目边界；
6. 模型路由由全局模型配置与角色绑定解析；默认使用相同的全局模型配置，但派遣者可指定
   `reasoning_effort` 和 token/cost/time/steps 等额度，必须在平台/项目上限内并随实例冻结；
   Preset 不直接写 provider/key，也不默认复制模型配置；
7. 解析结果写入 EffectiveAgentProfile 哈希，Run/AgentInstance 恢复时使用冻结版本。

## 4. 常驻基础工具与渐进披露

### 4.1 Level 0：常驻基础工具层

当 ExecutionEnvironment 支持时，以下工具/动作从 AgentInstance 第一轮起可用，不依赖 Pack 激活：

- `shell / bash`
- `python` 与/或 `QuickJS` 运行环境
- 文件/workspace 读取与写入
- `artifact.read`（分页读取大输出）
- HTTP 请求、浏览器会话（环境支持时）
- `ask`、`delegate`、`finish`、`record_observation` 等控制动作
- `capability.search`、`skill.search`（或等价发现入口）

常驻层不等于无限制：仍需 scope、RoE、effect class、审批、超时、artifact 绑定和输出约束。
Preset/Role 不能通过提示词隐藏或删除常驻工具；项目/运行策略可以 deny/approval-gate，
此时模型必须看到明确原因（policy denied、environment unsupported、provider unavailable 等）。
在完全放开/开放授权模式（如 `open_mode`）下，环境支持且位于授权 scope/RoE 内的基础工具不应
再因额外通用策略被拒绝；平台硬边界、清理/readback 和秘密隔离仍不可越过。

### 4.2 Level 1—4：专业能力渐进披露

1. **能力目录摘要**：可用领域/Pack 名称、用途、依赖和大致工具数量；
2. **检索/匹配**：模型按目标或观察到的能力缺口调用 `capability.search`，得到 Pack 候选；
3. **激活**：模型/策略激活候选 Pack，下一轮注入其原生工具 schema（只用 schema，不给隐藏 workflow）；
4. **深入结果**：工具只返回有界摘要、结构化字段和 artifact/evidence 指针，细节用
   `artifact.read`、资源读取或再次工具调用获取。

激活策略：

- 基础层与已激活 Pack 的 tool schema 在一次 AgentInstance/Run 内尽量保持粘性，避免每轮变动导致前缀缓存失效；
- Pack 激活有明确原因、版本、manifest hash 和 provider preflight；失败时以可理解结果回传模型；
- 不因任务类型机械地过滤全部工具；能力发现只决定“可执行能力”，不决定模型探索路径；
- 允许取消不再需要的高成本 Pack，但必须有策略并记录缓存/上下文变化。

### 4.3 工具描述合同

工具描述必须由结构化元数据生成，至少包含：

- 稳定 ID、版本、所属 Pack/Provider；
- 做什么、何时适合/不适合；
- 输入 schema 与目标语义；
- scope_type、effect class、risk、审批要求和清理要求；
- 环境/Provider 前置条件与不可用原因；
- 结构化输出 contract、摘要/截断规则、artifact/evidence 指针；
- 失败/重试语义与安全注意事项。

工具描述是语义合同，不写固定解题步骤、不包含目标名/竞赛名/CVE 特判。

## 5. Skills 与知识渐进召回

- Preset 可带通用基础 Skills；Role 给出推荐 Skill；ProjectPolicy 过滤允许的 Skills；Run 冻结选中版本；
- Skills 采用“目录摘要 -> 模型检索/Role 推荐 -> 激活正文 -> 读取附带脚本/资源”分层；
- Skill 是可信的安全方法资料，但不能凌驾于平台安全、scope、Judge/Evaluator 和终态之上；
- Skill 激活与 Pack 激活分别计量；激活后的正文/资源有版本、hash 和证据来源；
- Knowledge 默认不注入；由能力或模型显式检索，项目只能使用已绑定来源，竞争模式默认关闭跨 Run 知识/记忆；
- Skill/Knowledge 的召回应可解释：为什么被召回、来自哪个版本/来源、与当前目标的关系。

## 6. 多 Agent 循环与委派协议

### 6.1 根 Agent / 组织者

根 AgentInstance（通常 `main`）收到：

- 用户/竞赛任务目标、RunContract、scope/环境摘要；
- 项目/工作会话摘要和相关记忆；
- 可用 Preset/Role 目录与权限摘要；
- 自己的常驻基础工具与已激活 Pack。

它决定：直接调用工具、委派给子 Agent、请求证据下钻、提问、等待/暂停、提交交付物或结束。
它不应默认接收子 Agent 的原始工具输出。

### 6.2 委派请求

`DelegationRequest` 至少包含：

- `role_id`（必需）与可选 `preset_id`；
- 子目标、成功条件、边界和期望返回物；
- 任务相关上下文/事实摘要，不传无关会话历史；
- 允许的 scope/资源子集、时间/步骤/token 预算和最大子深度；
- 可用工具/Skill/evidence 指针；禁止项和不确定项；
- 返回值 schema 与是否需要并行/互斥信息。

平台根据父实例策略、ProjectPolicy、RunContract、Environment 和预算解析并冻结子实例。
子实例能继续调度后代，但受同一套深度、数量、预算、scope、租约和审批限制。
`delegate` 控制动作支持两种合法形态：单条 `role/objective` 请求，或 `tasks` 列表中的多条
独立请求。多条请求共享父 Run 的预算账本，平台为每个子实例分配不超过剩余预算的独立份额，
总数不得超过 `max_delegations`；平台只对通过契约的请求并行执行，未知或越权请求分别记录失败
回执，不能让一个坏请求跳过整批预算边界。

### 6.3 结构化回执

`DelegationResult` / 子实例回执必须包含：

- `status`：completed/partial/blocked/failed/cancelled；
- `summary`、`key_findings` 或 `deliverables`；
- `evidence_refs`、`artifact_refs`、claim/verdict/evaluator 相关引用；
- `unresolved_gaps`、`blocking_reason`、`next_recommended_action`；
- `steps_used`、token/cost、模型和实例 id、预算剩余；
- 任何未验证候选必须标记为 candidate，不得伪装成 confirmed finding。

根 Agent 可以按需读取证据/artifact 复核，而不是盲信摘要。平台负责把子结果绑定到
同一 Run/项目证据身份，不创建第二个真相源。

### 6.4 并行、并发和副作用

- 只读/独立分析可以在预算内并行创建多个子 AgentInstance；是否需要并行由 Preset/委派策略决定；
- 模型可用一次批量 `delegate` 发起并行只读/独立分析；平台确有 `delegate_many` 生产调用路径，
  而不是保留未被调用的内部方法；
- 当某道题的预算因可验证进展被续算时，任务可声明通用 `auto_delegate_role`。平台只在官方
  Evaluator 明确 rejected、连续失败达到停滞门槛或存在竞争性证明分支时触发有界独立复核；
  没有真实停滞信号时不无条件消耗预算。初始子预算只取剩余额度的 12%，模型不是被迫放弃主路径，
  子结果只作为证据回执进入上下文；
- 每次委派回执记录新证据/artifact 数量、子实例成本、单位新证据成本和是否产生实际贡献；后续自动
  续投必须有上一轮有效贡献，且仍受 `max_delegations`、深度、总预算和模型/目标边界约束；
- 同目标写操作、审批绑定和清理必须受 per-target mutation lock、lease 和幂等约束；
- 并发子实例不能互相覆盖 artifact/evidence/working memory；共享项目状态只能通过平台合并；
- 取消/超时从父实例向下传播；已完成子实例不能因父级取消被重写为成功；
- 默认执行/错误/超时/阻塞状态均如实回传，不隐藏子实例失败。

### 6.5 竞赛/headless 端到端路径

竞赛是同一 Harness 的一个运行形态：

1. Runner 读取 task manifest（题目文本、附件、目标/scope、官方 Evaluator/Submission 合同、
   预算、时间、网络、环境和结果提取规则）；
2. Attachments 进入隔离 workspace；Run 以 `main`（或配置允许的起始 Preset）+ Adapter
   创建 Root AgentInstance；
3. 根实例读取题目/附件，识别问题类型，按需调度 `ctf/general/benchmark` 与专业 Role
   （Crypto/RE/Pwn/Forensics/Web 等）；可以并行分析独立子问题；
4. 专业实例调用常驻基础工具与按需 Pack，返回结构化答案/证据/脚本/artifact 指针；
5. 根实例综合解，交给平台受控的 `submit_solution`/提交工具；官方 Evaluator 的
   accepted/pending/rejected/unknown 回到 Run 上下文；
6. 根据官方反馈修订、重试或在预算/时限/终态条件下真实结束；最终只输出官方判定支持的
   答案/flag/solution 和完整 trace/report/artifacts；
7. 同一 Run 可由专业模式/项目任务展示；headless 入口输出标准化结果 bundle，不依赖 UI。
8. 操作员可把一份评测说明（SP/API 文档）交给 `competition --brief`：有界模型只抽取严格类型的
   HTTP 目录、Target Lifecycle、提交回执和字段映射，平台验证相对路径、字段路径、环境变量占位、
   显式目标 scope 和辅助健康检查端点后生成标准 `suite.yaml`/`task.yaml`/`challenge.yaml`；
   默认只编译，`--execute` 才启动 BenchmarkSuiteHarness。模型抽取结果不包含命令、凭据或任意 URL，
   新增 benchmark 仍只走声明式 Adapter/Evaluator/Lifecycle 合同，不修改 Kernel。

该路径必须遵守已有
[Challenge Session](../runtime-v3-contracts/24-challenge-session.md) 和
[Competition Harness](../runtime-v3-contracts/26-competition-harness.md) 的隔离、可杀死的
wall-time、附件防穿越、会话恢复、保留策略和 secret 规则；Harness 不重新实现另一套竞赛容器或终态逻辑。

### 6.6 长任务持久化与连续运行（D-09）

面向 `continuity_mode=sustained` 的持续作业（可正交组合 `assessment/ctf/benchmark`、
`target_context=live/lab/competition` 等），采用 **Sustained Operation + Durable Run**
模型，而不是无限生命周期的单一 Run：

- Catalog 层（Project/WorkSession）保存长期目标、scope/RoE、启用资源、时间窗、总预算、触发/
  续跑策略和关联 Run 列表；WorkSession 可表示一个 Sustained Operation（持续作业）；
- Run 仍保持有界、可 checkpoint、可恢复、可终态；长 wall-time 的 Run 必须持续写事件/checkpoint、
  受 lease/heartbeat 和预算控制，不能依赖易失的进程内上下文；
- supervisor/recovery 根据 lease 接管崩溃/失联的 owner，从事件 cursor/checkpoint 恢复；pending
  action 用幂等键持久化，状态未知的副作用先 readback/补偿/清理再决定重试，禁止盲目重复；
- provider、网络、Evaluator pending 或审批等待是可恢复的持久化等待状态，带原因、退避和重试计划，
  不能误判为终态；只有明确终态/取消/预算终止才结束；
- Sustained Operation 可在前一个 Run 结束/等待/失败后，依据策略在同一项目/会话中创建后续 Run，复用项目
  资产/证据/受控记忆，保持覆盖连续性；不能靠无边成长上下文“一直跑”；
- 竞赛 headless 复用 Challenge/Competition 隔离、wall-time、取消、恢复与结果保留规则；不依赖 UI；
- “不中断”承诺的是状态不丢、进度可恢复、危险动作不重复、等待不误判、授权/规则允许时自动续跑；
  外部环境故障无法消除，此时必须显示真实 `waiting/paused/partial/failed`。

## 7. 上下文与缓存架构

### 7.1 每个 AgentInstance 的上下文分层

AgentInstance 不共享一个可变对话数组。上下文由确定性的 ContextBuilder 为每个实例构造：

1. **平台不变量前缀**：安全、scope、证据、清理、终态和秘密规则；
2. **Agent 组合前缀**：Preset、Role、EffectiveAgentProfile hash、职责和返回合同；
3. **项目/任务前缀**：Project scope 摘要、RunContract、DeliveryContract、环境能力和策略；
4. **工具/技能层**：常驻基础工具定义、已激活 Pack 的稳定原生工具 schema、已加载 Skills；
5. **追加历史**：模型原生 tool_calls + 配对 tool observations，不重写；
6. **动态尾部**：当前工作板、待审批、最近观察、证据/artifact 指针、evaluator 反馈和预算状态。

大输出只进 artifact；历史中保留可读摘要、状态和 opaque artifact/evidence 引用。上下文
永远不暴露 obligation/debt/settlement/内部 repair schema 或平台私有 action JSON。

### 7.2 压缩与恢复

压缩只能在明确的 checkpoint/高水位触发，保留稳定压缩根。至少保留：

- 原始 objective、成功条件和交付/验收契约；
- 已知约束、scope、审批和未决问题；
- 关键证据/artifact 指针和未解决 blocker；
- mutation baseline/readback/cleanup 状态；
- evaluator 最新状态和终态候选。

普通轮次不得重写历史来“清理 token”。恢复必须基于事件游标/checkpoint 和冻结的
AgentInstance 绑定，而不是从摘要或模型记忆重建真相。

### 7.3 缓存策略

- 常驻基础工具定义、平台不变量、Preset/Role 和任务前缀保持稳定；
- 专业 Pack 激活后在一个 AgentInstance/Run 内保持粘性；避免每轮增删 schema；
- 需要切换时记录激活/停用原因、manifest hash、前后稳定前缀 hash 和上下文变化；
- steady-state prompt-cache 命中率以既定的 >=90% 为门禁（覆盖工具定义与追加历史）；
- 竞争/预算紧张时优先减少重复上下文和低价值摘要，不牺牲证据指针和未决状态。

## 8. 分层记忆架构

### 8.1 四层作用域

| 作用域 | 内容 | 所有者/可见性 | 是否可跨项目 |
| --- | --- | --- | --- |
| AgentInstance working memory | 当前子目标的计划、观察摘要、未决问题和证据指针 | 仅该实例；父只拿结构化回执 | 否 |
| WorkSession memory | 当前 Agent 会话或专业任务会话的目标、决定、澄清、任务版本历史 | 该 WorkSession/其 Run；用户可见 | 否 |
| Project memory | 项目范围事实、资产/覆盖、已接受发现、资源策略和历史约束 | 项目内 Agent 只读共享；修改需证据/平台批准 | 否 |
| Global Knowledge / Skill memory | 可复用安全方法、Skills、公开知识 | 全局目录，按能力/授权检索 | 设计上跨项目，但不含具体项目秘密 |

### 8.2 写入、召回和信任

- 记忆是平台保存的带来源摘要/事实，不替代 Run 事件、Evidence 或 Finding；
- 候选写入必须带 source run/observation/evidence、scope、置信度和过期策略；
- 不可信目标/工具输出不能自动提升为 platform instruction 或 confirmed project fact；
- 项目事实只能由平台投影或 Judge/Verifier 确认的证据提升；
- 召回结果必须显示来源、时间、作用域和可信状态；不同项目严格隔离；
- 竞赛/评测 profile 默认禁用跨 Run 记忆；秘密、凭据、原始提交内容不得进入长期记忆；
- 记忆支持删除、过期和审计；AgentInstance 取消/失败不回写成功记忆。

### 8.3 记忆与知识/证据的区别

- **Evidence/Artifact** 是不可变原始真相与引用；
- **Memory** 是基于证据的摘要、关联或个人化上下文，可过期/重建；
- **Knowledge/Skill** 是全局可复用的领域方法，不带项目私有事实。

前端或组织者看到结论时必须能下钻到 Evidence/Artifact，而不能只依赖 Memory 文本。

## 9. Prompt 与 Description Registry

### 9.1 记录模型

建立统一版本化注册表（文件形式与详细 schema 由 H-M1 模块设计确定）：

- `registry_id/version`、作用域（platform/preset/role/skill/tool/adapter）；
- 受众（model-facing / operator-facing）、语言/本地化说明；
- 摘要、正文、引用资源、hash、兼容 capability/pack/adapter 版本；
- 变更记录和测试引用。

Prompt 组合顺序固定：

```text
platform invariants
  -> execution preset guidance
  -> role mission guidance
  -> project/run/scope contract
  -> active skill guidance
  -> catalog / active tool descriptions
  -> dynamic workboard and observations
```

Preset/Role/Skill/Tool 不能通过提示词改写前面的平台不变量或 Judge/Evaluator 规则。模型可见
文本与 UI 本地化标题/描述可以源自同一元数据，但渲染和受众分离。

### 9.2 反漂移规则

- 不出现目标名、DVWA、CVE 编号、Benchmark 固定 URL、固定 payload/flag 正则或客户名作为 Prompt 分支；
- 工具描述不包含固定解题步骤；Skill 不强制替代模型探索；
- 所有 Prompt/Description 变更需有影响测试、版本和缓存影响说明；
- 无真实 producer 的工具不得用漂亮的描述伪装“可用”；
- 每个 Preset/Role/Skill/Tool 必须有最小完整描述和兼容测试，禁止空壳。

## 10. 模型路由、预算与故障反馈

- Preset/Role 不保存 provider secret；模型通过全局 ModelConfig 和模型角色绑定解析，
  最终 provider/model/route 在每个 AgentInstance 创建时冻结；
- 默认使用相同的全局模型配置；派遣者可在平台/项目上限内为本次 AgentInstance 选择
  `reasoning_effort` 和 token/cost/time/steps 等额度；选择结果冻结并可审计，不能绕过全局配置；
- 每个 AgentInstance 有独立 steps/token/cost/time budget，父子预算有总量约束；
- 委派给子实例的 token budget 取父级剩余额度与单次委派合同上限
  `MAX_AGENT_TOKEN_BUDGET = 2,000,000` 的较小值；子实例及后续覆盖只能在该边界内收紧；
- provider/protocol/tool/scope/approval/evaluator 失败按结构化 observation 返回，不把
  provider 失败伪装成任务失败或成功；
- 瞬时 provider/tool 失败可按明确策略重试；有副作用动作禁止盲目 fallback 导致重复执行；
- 子实例 blocker、timeout、cancel 沿父子关系传播并记录，根实例决定重派、让其他角色接手、
  继续等待、请求用户审批或诚实结束。

## 11. 观测指标与测试门

每个 Harness 版本至少记录并测试：

- 上下文：prompt tokens、cache hit rate、稳定前缀 hash、压缩次数、artifact 引用使用率；
- 工具披露：常驻工具数量、激活 Pack 数、激活/停用延迟、schema token、无效激活/未找到能力原因；
- 多 Agent：实例树深度/数量、委派成功率、子任务预算、回执证据完整率、父子取消传播；
- 隔离：组织者上下文是否出现子实例原始长输出、跨项目/跨会话 memory 泄漏、秘密泄漏；
- 恢复：checkpoint/lease/restart 后重放一致性、危险动作不重复、清理 debt 可见；
- 竞赛：识题到首次提交时间、提交次数、官方 feedback 消费率、最终 accepted/rejected/partial 真实性；
- 缓存与性能：稳态 cache >=90%、上下文水位、工具延迟、总成本；
- 反回归：新增 adapter/domain/preset/role 不改 Kernel/Judge/settlement/页面业务分支。

Gold gate 至少包含：

1. 一个多 Agent 多 Role 的 Web/Recon/OSINT 垂直切片（离线 fixture）；
2. 一个需要调度 Crypto/RE/Web 中至少两类角色的竞赛/CTF 样题（离线 evaluator）；
3. 一个外部 evaluator pending/rejected/accepted 反馈驱动修订的闭环；
4. 故障注入：provider 失败、工具超时、scope 拒绝、子 Agent 失败、父级取消、恢复；
5. 缓存/上下文回放与最小浏览器/API 投影验收（产品阶段）。

Live acceptance 只在离线 golden trace、holdout 和回归门禁全部通过后进行。

## 12. 接口与合同变更候选（仅设计，不实施）

后续模块设计应明确：

- 配置目录新增 `ExecutionPresetSpec`（或等价配置）与 Role manifest 的组合解析；
- Run/AgentInstance 持久化 root binding、parent/depth、Preset/Role、effective hash、预算和状态；
- `DelegationRequest` 支持可选 preset、资源子集、返回 schema、并行/互斥声明；
- `DelegationResult` 扩展 evidence/artifact refs、gaps、blocker、实例 id、预算消耗；
- `TaskSpec`/RunReadModel 暴露 root/child provenance、delivery summary、competition result；
- Prompt/Description/Skill/Tool 注册表 schema、版本化与 hash；
- BaseTools 与 Pack 激活结果、provider preflight 和模型可见不可用原因；
- Memory scope/write policy/expiry/delete 与 competition 默认关闭规则；
- Competition/headless result bundle 与 Product WorkSession/Project Task 的映射。

这些候选必须由 R1 专门模块设计和合同测试确认，不能直接改 Kernel 里的领域分支。

## 13. Harness 模块计划与依赖

| 模块 | 范围 | 前置 |
| --- | --- | --- |
| H-M1 配置与注册表 | Preset/Role/Skill/Tool/Prompt/Description registry、版本/hash/兼容校验 | R0 已冻结 |
| H-M2 AgentInstance 与委派 | root/child provenance、DelegationRequest/Result、预算/取消/并发/租约与清理 | H-M1 |
| H-M3 常驻工具与渐进披露 | BaseTools 稳定层、capability/skill 搜索激活、provider preflight、缓存策略 | H-M1 |
| H-M4 上下文与记忆 | 每实例 ContextBuilder、追加历史、压缩/恢复、四层 Memory 与隔离 | H-M1/M2 |
| H-M5 竞赛/headless 编排 | manifest/attachments、main 调度、官方 evaluator 反馈闭环、结果 bundle | H-M2/M3/M4 + Competition contracts |
| H-M6 观测与验收 | 指标、golden trace、故障注入、缓存/隔离/恢复/竞赛模板与浏览器验收 | H-M2..M5 |

推荐实施顺序：H-M1 -> H-M2/H-M3 -> H-M4 -> H-M5 -> H-M6。具体子模块在进入实现前需各自详细设计。

## 14. Preset/TargetContext/Continuity 与 Role 覆盖设计自评

### 14.1 Preset 和正交维度

R0 确认的起始 Preset 为 `main / general / assessment / ctf / benchmark`：

- `main` 是组织者，不绑定固定领域；`general` 是可直接工作的通用执行者；
- `assessment` 是广义评估/收集/探索任务族：资产探测收集、供应链搜集探索、云资产探索、
  OSINT/开源情报、Web/API/Host 评估、审计和报告等都可以选择 `assessment` 与相应 Role/Skill；
- `ctf` 面向 flag/答案/挑战求解，`benchmark` 面向官方 Evaluator/Oracle/Submission 交付；
- `live` 是 `TargetContext` 值（`lab / live / competition`），不是 Preset：
  它表示实网环境（真实授权业务/生产/云环境），不等同于“长期运行”；
- `continuity_mode` 是 `single_run / sustained`，不是 Preset：持续作业通过 Sustained Operation
  与可恢复 Run 实现，可与 `assessment + live` 或 `assessment + lab` 等组合；
- `competition` 不单列 Preset，由 `TargetContext=competition` + Preset（`main/ctf/benchmark` 等）
  + Competition/Evaluator Adapter 组成；Professional Mode 可以显示组合模板，如
  `Live Assessment` = `assessment + live + single_run`、
  `Sustained Live Assessment` = `assessment + live + sustained`；
- Preset 只携带通用纪律、基础工具使用规则、上下文/记忆/委派策略和通用 Skill 基线；专业 packs/
  Skills/领域方法放到 Role + Skill，避免 Preset×Role 组合重复或冲突。

### 14.2 Role 覆盖设计（最终方向）

Role 必须真正支撑所有能力域。H-M1 采用以下 19 个领域 Role 目录，另保留 3 个核心模型角色
（`main_agent`、`evidence_judge`、`objective_verifier`），并建立
Role-Capability Coverage Matrix；任何 capability pack/domain 至少要落到一个 Role 或
`general` + Skill 的合作路径，禁止形成孤立无指导的能力：

| 能力域 | Role / 协作角色 | 能力覆盖要点 |
| --- | --- | --- |
| Web | `web_security_analyst` | HTTP、浏览器、会话、输入处理、客户端行为、Web 漏洞 |
| API | `api_security_analyst` | REST/GraphQL/gRPC、契约差异、授权/对象权限/状态转换 |
| 源码/白盒/供应链 | `whitebox_code_analyst` | 源码、调用/数据流、依赖/SBOM、patch diff；与 OSINT/Recon 协作供应链探索 |
| 密码 | `cryptography_analyst` | 编码、古典/现代密码、数论、协议与密钥分析 |
| 逆向 | `reverse_engineer` | ELF/PE/Mach-O/APK、反汇编/反编译、控制流 |
| 取证 | `digital_forensics_analyst` | 磁盘、内存、网络、日志、浏览器、注册表、时间线 |
| CTF | `ctf_solver` | challenge 阅读、flag/答案、挑战交付 |
| 资产探测 | `reconnaissance_analyst` | DNS/TLS/CIDR/端口/服务/技术栈与资产覆盖 |
| OSINT | `osint_analyst` | 公开来源、实体关系、证书/组织/人员、来源可信度 |
| 二进制/Pwn | `binary_and_pwn_analyst` | mitigation、栈/堆、ROP、shellcode、远程进程 |
| 漏洞研究 | `vulnerability_research_analyst` | 白盒/黑盒发现、模糊测试、patch diff、CVE 复现 |
| 修复 | `repair_engineer` | patch/diff、构建/测试、回归、修复证明 |
| 漏洞利用 | `exploitation_analyst` | 跨域 PoC、payload、利用链、影响证明 |
| 端到端渗透 | `end_to_end_pentesting_analyst` | 多入口/多身份/多阶段攻击链 |
| 云安全 | `cloud_security_analyst` | AWS/Azure/GCP、IAM、对象存储、K8s/Serverless、云资产探索 |
| 对抗安全 | `adversarial_security_analyst` | C2、持久化、规避、检测与授权仿真 |
| Misc | `miscellaneous_challenge_solver` | 编码、隐写、压缩包、算法、协议、非常规输入 |
| Host / AD | `host_and_directory_security_analyst` | Host/AD 暂时合并；AD 深度成熟后再独立拆分 |
| Benchmark/Evaluator | `evaluated_challenge_solver` | 官方 Evaluator/Oracle/Benchmark 提交与反馈 |

供应链暂不单列 Role：由 `whitebox_code_analyst`（依赖/SBOM/源码/CI 配置）、
`osint_analyst`（供应商/公开暴露/来源）与 `reconnaissance_analyst`（外部资产/域名）协作，
使用 `supply-chain`/依赖能力包；若供应链形成独立交付/证据模型和 holdout，再在目录评审中拆分。
`assessment` 可与上述任一 Role 组合，覆盖资产探测收集、供应链探索、云资产探索、OSINT/开源情报、
评估和报告；`target_context` 决定 lab/live/competition，`continuity_mode` 决定 single_run/sustained，
不把三者混成一个枚举。

### 14.3 Prompt/Description 作者归属

平台/Preset/Role/Skill/Tool/Adapter 的结构化 Prompt 和描述由系统维护者编写、版本化并评审，
普通用户不能直接编辑系统 Prompt。每个 Preset/Role 的提示词只写自身职责和约束，由 Registry 在
运行时确定性组合；禁止复制整段通用说明、写死工具序列或引用具体靶场名称。Prompt 变更必须通过
冲突/缓存/版本/回归测试。

## 15. R0 决策状态

截至 2026-12-18，D-01 至 D-10 已结合操作员反馈完成设计结论并经跨文档审计关闭：正交
Preset/TargetContext/Continuity 模型、`live`（实网环境）语义、`sustained`（持续作业）连续性、
Role 全能力覆盖和 Prompt 作者归属均已明确。详见
[`r0-design-decisions.md`](r0-design-decisions.md)、
[`r0-design-audit-2026-12-18.md`](../audit/r0-design-audit-2026-12-18.md) 与
[`r0-implementation-roadmap.md`](r0-implementation-roadmap.md)。R0 已冻结；进入 R1 前仍须按路线图
完成 H-M1/H-M2 模块级详细设计，且不得把设计冻结表述为业务功能已经实现。
